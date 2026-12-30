//! The server as real clients use it, and as attackers would.

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use obscura_core::{
    Uuid,
    account::{Account, AccountRecord, SecretKey, SignInChallenge},
    api::*,
    item::Item,
    secret::{Key, SecretString},
    vault::{Change, Checkpoint, Vault},
};
use obscura_server::{
    App, router,
    store::{DbKey, SESSION_SECONDS, Store, verify},
    unix_now,
    web::Web,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
};
use tempfile::TempDir;
use tower::ServiceExt;

const ORIGIN: &str = "https://vault.example";
const DB_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn key() -> DbKey {
    DbKey::parse(DB_KEY).unwrap()
}

struct Server {
    dir: TempDir,
    store: Arc<Mutex<Store>>,
    router: Router,
}

impl Server {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(Store::open(&dir.path().join("o.db"), key()).unwrap()));
        let router = router(Arc::new(App::new(store.clone(), ORIGIN.into(), true)));
        Self { dir, store, router }
    }

    fn invite(&self) -> String {
        let code = obscura_server::random_token();
        self.store.lock().unwrap().invite(&code, "Someone", unix_now()).unwrap();
        code
    }

    async fn raw(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: String,
    ) -> (StatusCode, Vec<u8>) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("content-type", "application/json")
            .header("x-real-ip", "192.0.2.1");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let answer = self.router.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
        let status = answer.status();
        (status, answer.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    async fn send(&self, method: &str, path: &str, token: Option<&str>, body: &impl Serialize) -> StatusCode {
        self.raw(method, path, token, serde_json::to_string(body).unwrap()).await.0
    }

    async fn fetch<T: DeserializeOwned>(&self, path: &str, token: Option<&str>) -> Result<T, StatusCode> {
        let (status, body) = self.raw("GET", path, token, String::new()).await;
        if status.is_success() { Ok(serde_json::from_slice(&body).unwrap()) } else { Err(status) }
    }

    async fn challenge(&self, account: Uuid, device: Uuid) -> SignInChallenge {
        let body = serde_json::to_string(&ChallengeRequest { account, device }).unwrap();
        let (status, body) = self.raw("POST", "/challenge", None, body).await;
        assert_eq!(status, StatusCode::OK);
        let c: Challenge = serde_json::from_slice(&body).unwrap();
        SignInChallenge { origin: ORIGIN.into(), device, nonce: c.nonce.try_into().unwrap() }
    }

    async fn answer(
        &self,
        c: &SignInChallenge,
        account: Uuid,
        signature: &[u8],
    ) -> Result<Session, StatusCode> {
        let body = serde_json::to_string(&SignIn {
            account,
            device: c.device,
            device_name: "Phone".into(),
            nonce: c.nonce.to_vec(),
            signature: signature.to_vec(),
        });
        let (status, body) = self.raw("POST", "/sign-in", None, body.unwrap()).await;
        if status.is_success() { Ok(serde_json::from_slice(&body).unwrap()) } else { Err(status) }
    }

    async fn sign_in(&self, account: &Account, device: Uuid) -> Result<Session, StatusCode> {
        let c = self.challenge(account.id, device).await;
        self.answer(&c, account.id, &account.sign_in(&c)).await
    }
}

struct Person {
    secret: SecretKey,
    account: Account,
    record: AccountRecord,
    vault: Vault,
    device: Uuid,
    token: String,
    checkpoint: Checkpoint,
    item: Uuid,
}

fn password(s: &str) -> SecretString {
    SecretString::new(s)
}

fn item(p: &str) -> Item {
    Item { title: "Findable title".into(), password: password(p), ..Item::default() }
}

async fn join(server: &Server) -> Person {
    let secret = SecretKey::generate();
    let (account, record) = Account::create(&password("master"), &secret).unwrap();
    let (id, key) = (Uuid::new_v4(), Key::generate());
    let wrapped_key = account.wrap_vault_key(id, &key);
    let vault = Vault::new(id, key);
    let entry = Uuid::new_v4();
    let first = vault.commit(None, &[Change::Put(entry, &item("Findable password"))]).unwrap();
    let request = Register {
        invite: server.invite(),
        record: record.clone(),
        vault: NewVault { id, wrapped_key, first: (&first).into() },
    };
    assert_eq!(server.send("POST", "/register", None, &request).await, StatusCode::CREATED);
    // The invitation is used up.
    assert_eq!(server.send("POST", "/register", None, &request).await, StatusCode::FORBIDDEN);
    let device = Uuid::new_v4();
    let token = server.sign_in(&account, device).await.unwrap().token;
    Person { secret, account, record, vault, device, token, checkpoint: first.checkpoint, item: entry }
}

#[tokio::test]
async fn a_new_device_gets_everything_from_the_kit_and_password() {
    let server = Server::start();
    let me = join(&server).await;

    // All it has: the address, account id, secret key and password.
    let secret = SecretKey::from_text(me.secret.to_text().expose()).unwrap();
    let record: AccountRecord = server.fetch(&format!("/accounts/{}", me.account.id), None).await.unwrap();
    let account = Account::unlock(&record, &password("master"), &secret).unwrap();
    let session = server.sign_in(&account, Uuid::new_v4()).await.unwrap();
    let token = Some(session.token.as_str());
    let list: Vec<VaultSummary> = server.fetch("/vaults", token).await.unwrap();
    let vault = Vault::new(list[0].id, account.unwrap_vault_key(list[0].id, &list[0].wrapped_key).unwrap());
    let got: VaultContents = server.fetch(&format!("/vaults/{}", vault.id), token).await.unwrap();
    let at = vault.accept(None, got.version, &got.manifest).unwrap();
    assert_eq!(
        vault.open_item(&at, got.items[0].id, &got.items[0].sealed).unwrap(),
        item("Findable password")
    );

    let devices: Vec<Device> = server.fetch("/devices", token).await.unwrap();
    assert_eq!((devices.len(), devices.iter().filter(|d| d.current).count()), (2, 1));
    // Signing the first device out stops it at once.
    let path = format!("/devices/{}", me.device);
    assert_eq!(server.send("DELETE", &path, token, &()).await, StatusCode::NO_CONTENT);
    assert_eq!(
        server.fetch::<Vec<Device>>("/devices", Some(&me.token)).await.unwrap_err(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn commits_are_in_order_whole_and_incremental() {
    let server = Server::start();
    let me = join(&server).await;
    let (path, token) = (format!("/vaults/{}", me.vault.id), Some(me.token.as_str()));
    let commits = format!("{path}/commits");
    let new = Uuid::new_v4();
    let two = me.vault.commit(Some(&me.checkpoint), &[Change::Put(new, &item("n"))]).unwrap();
    let rival = me.vault.commit(Some(&me.checkpoint), &[Change::Delete(me.item)]).unwrap();

    // Two devices at once: exactly one wins, and the other changes nothing.
    let (two_, rival_) = (CommitRequest::from(&two), CommitRequest::from(&rival));
    let (a, b) = tokio::join!(
        server.send("POST", &commits, token, &two_),
        server.send("POST", &commits, token, &rival_)
    );
    let mut both = [a, b];
    both.sort();
    assert_eq!(both, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);
    let winner = if a == StatusCode::NO_CONTENT { &two } else { &rival };

    let got: VaultContents = server.fetch(&format!("{path}?since=1"), token).await.unwrap();
    let at = me.vault.accept(Some(&me.checkpoint), got.version, &got.manifest).unwrap();
    assert_eq!(at, winner.checkpoint);
    assert_eq!(got.items.len(), winner.items.len());

    // A commit that can't be stored whole isn't stored at all.
    let mut bad: CommitRequest =
        (&me.vault.commit(Some(&at), &[Change::Put(new, &item("x"))]).unwrap()).into();
    bad.items.push(SealedItem { id: Uuid::new_v4(), sealed: vec![0; 1024 * 1024 + 1] });
    assert_eq!(server.send("POST", &commits, token, &bad).await, StatusCode::UNPROCESSABLE_ENTITY);
    let after: VaultContents = server.fetch(&path, token).await.unwrap();
    assert_eq!((after.version, &after.manifest), (2, &got.manifest));

    for version in [0, 1, 2, 4, u64::MAX] {
        bad = CommitRequest { version, manifest: vec![1], items: vec![], deleted: vec![] };
        assert_eq!(server.send("POST", &commits, token, &bad).await, StatusCode::CONFLICT, "{version}");
    }
}

#[tokio::test]
async fn nobody_reaches_another_account() {
    let server = Server::start();
    let (me, them) = (join(&server).await, join(&server).await);
    let token = Some(them.token.as_str());
    let path = format!("/vaults/{}", me.vault.id);
    assert_eq!(server.fetch::<VaultContents>(&path, token).await.unwrap_err(), StatusCode::NOT_FOUND);
    let commit: CommitRequest = (&me.vault.commit(Some(&me.checkpoint), &[]).unwrap()).into();
    assert_eq!(server.send("POST", &format!("{path}/commits"), token, &commit).await, StatusCode::NOT_FOUND);
    let taken = NewVault {
        id: me.vault.id,
        wrapped_key: vec![1],
        first: CommitRequest { version: 1, manifest: vec![1], items: vec![], deleted: vec![] },
    };
    assert_eq!(server.send("POST", "/vaults", token, &taken).await, StatusCode::CONFLICT);
    assert_eq!(
        server.send("DELETE", &format!("/devices/{}", me.device), token, &()).await,
        StatusCode::NOT_FOUND
    );
    let list: Vec<VaultSummary> = server.fetch("/vaults", token).await.unwrap();
    assert_eq!(list.iter().map(|v| v.id).collect::<Vec<_>>(), [them.vault.id]);

    // And no token, or a made-up one, reaches nothing at all.
    let id = Uuid::new_v4();
    for (method, path) in [
        ("PUT", "/account".to_string()),
        ("GET", "/devices".into()),
        ("DELETE", format!("/devices/{id}")),
        ("GET", "/vaults".into()),
        ("POST", "/vaults".into()),
        ("GET", path.clone()),
        ("POST", format!("{path}/commits")),
    ] {
        for token in [None, Some(""), Some("nonsense")] {
            let (status, _) = server.raw(method, &path, token, "{}".into()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }
}

#[tokio::test]
async fn sign_in_cannot_be_replayed_relayed_or_probed() {
    let server = Server::start();
    let me = join(&server).await;
    let id = me.account.id;
    let c = server.challenge(id, me.device).await;
    let signature = me.account.sign_in(&c);
    assert!(server.answer(&c, id, &signature).await.is_ok());
    let refused = Some(StatusCode::FORBIDDEN);
    assert_eq!(server.answer(&c, id, &signature).await.err(), refused);

    // Signed for a phishing server, then passed on to this one.
    let c = server.challenge(id, me.device).await;
    let elsewhere = SignInChallenge { origin: "https://vau1t.example".into(), ..c.clone() };
    assert_eq!(server.answer(&c, id, &me.account.sign_in(&elsewhere)).await.err(), refused);

    // The wrong password's key, and an account that doesn't exist, look the same.
    let (stranger, _) = Account::create(&password("x"), &me.secret).unwrap();
    let c = server.challenge(id, me.device).await;
    assert_eq!(server.answer(&c, id, &stranger.sign_in(&c)).await.err(), refused);
    assert_eq!(server.sign_in(&stranger, me.device).await.err(), refused);
}

#[tokio::test]
async fn sessions_expire() {
    let server = Server::start();
    let me = join(&server).await;
    let store = server.store.lock().unwrap();
    assert!(store.session(&me.token, unix_now() + SESSION_SECONDS - 60).unwrap().is_some());
    assert!(store.session(&me.token, unix_now() + SESSION_SECONDS + 60).unwrap().is_none());
}

#[tokio::test]
async fn changing_the_password_needs_the_old_one_and_signs_everyone_out() {
    let server = Server::start();
    let me = join(&server).await;
    let token = Some(me.token.as_str());
    let (new, record) = me.account.renew(&password("new"), &me.secret).unwrap();
    let moved = Vault::new(me.vault.id, Key::generate());
    let commit = me.vault.move_to(&moved, &me.checkpoint, &[Change::Put(me.item, &item("moved"))]).unwrap();
    let vaults = vec![Moved {
        id: me.vault.id,
        wrapped_key: new.wrap_vault_key(me.vault.id, &Key::generate()),
        commit: (&commit).into(),
    }];
    let digest = Moved::digest(&vaults);

    // A thief with only the session signs with a key of their own.
    let (thief, _) = Account::create(&password("t"), &me.secret).unwrap();
    let c = server.challenge(me.account.id, me.device).await;
    let forged = ReplaceRecord {
        record: record.clone(),
        vaults: vaults.clone(),
        nonce: c.nonce.to_vec(),
        signature: thief.authorise(&c, &record, &digest).to_vec(),
    };
    assert_eq!(server.send("PUT", "/account", token, &forged).await, StatusCode::FORBIDDEN);

    let c = server.challenge(me.account.id, me.device).await;
    let signature = me.account.authorise(&c, &record, &digest).to_vec();
    let mut weak = record.clone();
    weak.kdf.iterations = 1;
    let request = ReplaceRecord {
        record: weak,
        vaults: vaults.clone(),
        nonce: c.nonce.to_vec(),
        signature: signature.clone(),
    };
    assert_eq!(server.send("PUT", "/account", token, &request).await, StatusCode::UNPROCESSABLE_ENTITY);
    // Signed for these vaults and no others.
    let request =
        ReplaceRecord { record: record.clone(), vaults: vec![], nonce: c.nonce.to_vec(), signature };
    assert_eq!(server.send("PUT", "/account", token, &request).await, StatusCode::FORBIDDEN);

    // Properly signed, but a vault would be left behind, is out of date, is named
    // twice, or is someone else's: nothing changes at all.
    let mut stale = vaults.clone();
    stale[0].commit.version -= 1;
    let mut foreign = vaults.clone();
    foreign[0].id = Uuid::new_v4();
    for bad in [vec![], stale, [&vaults[..], &vaults[..]].concat(), foreign] {
        let c = server.challenge(me.account.id, me.device).await;
        let signature = me.account.authorise(&c, &record, &Moved::digest(&bad)).to_vec();
        let request =
            ReplaceRecord { record: record.clone(), vaults: bad, nonce: c.nonce.to_vec(), signature };
        assert_eq!(server.send("PUT", "/account", token, &request).await, StatusCode::CONFLICT);
    }
    let path = format!("/vaults/{}?since=0", me.vault.id);
    let same: VaultContents = server.fetch(&path, token).await.unwrap();
    assert_eq!(same.version, me.checkpoint.manifest.version);
    let same: AccountRecord = server.fetch(&format!("/accounts/{}", me.account.id), None).await.unwrap();
    assert_eq!(same, me.record);

    let c = server.challenge(me.account.id, me.device).await;
    let signature = me.account.authorise(&c, &record, &digest).to_vec();
    let request = ReplaceRecord { record: record.clone(), vaults, nonce: c.nonce.to_vec(), signature };
    assert_eq!(server.send("PUT", "/account", token, &request).await, StatusCode::NO_CONTENT);

    assert_eq!(server.fetch::<Vec<Device>>("/devices", token).await.unwrap_err(), StatusCode::UNAUTHORIZED);
    assert!(server.sign_in(&me.account, me.device).await.is_err());
    let got: AccountRecord = server.fetch(&format!("/accounts/{}", me.account.id), None).await.unwrap();
    assert_ne!(got, me.record);
    let account = Account::unlock(&got, &password("new"), &me.secret).unwrap();
    let token = server.sign_in(&account, me.device).await.unwrap().token;
    let got: VaultContents = server.fetch(&path, Some(&token)).await.unwrap();
    let at = moved.accept(Some(&me.checkpoint), got.version, &got.manifest).unwrap();
    assert_eq!(got.items.len(), at.manifest.items.len());
    assert_eq!(moved.open_item(&at, me.item, &got.items[0].sealed).unwrap(), item("moved"));
}

#[tokio::test]
async fn strangers_cannot_send_much() {
    let server = Server::start();
    let big = format!("{{\"invite\":\"{}\"}}", "a".repeat(20_000));
    for path in ["/register", "/challenge", "/sign-in"] {
        assert_eq!(
            server.raw("POST", path, None, big.clone()).await.0,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{path}"
        );
    }
}

#[tokio::test]
async fn strangers_are_slowed_down() {
    let server = Server::start();
    let mut last = StatusCode::OK;
    for _ in 0..40 {
        last = server.raw("GET", &format!("/accounts/{}", Uuid::new_v4()), None, String::new()).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

fn contains(path: &Path, needle: &[u8]) -> bool {
    std::fs::read(path).unwrap().windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn the_disk_holds_nothing_readable_and_a_backup_restores() {
    let server = Server::start();
    let me = join(&server).await;
    let dir = server.dir.path();
    let backup = {
        let store = server.store.lock().unwrap();
        let path = store.daily_backup(dir).unwrap().unwrap();
        assert!(store.daily_backup(dir).unwrap().is_none());
        store.daily_backup(&dir.parent().unwrap().join(format!("{}-new/a", me.device))).unwrap().unwrap();
        std::fs::remove_dir_all(dir.parent().unwrap().join(format!("{}-new", me.device))).unwrap();
        path
    };
    let mut files = 0;
    for file in std::fs::read_dir(dir).unwrap() {
        let file = file.unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let path = file.path();
        files += 1;
        for needle in [
            &b"SQLite format 3"[..],
            b"Findable",
            b"Someone",
            b"Phone",
            b"CREATE TABLE",
            me.account.id.as_bytes(),
        ] {
            assert!(!contains(&path, needle), "{} has {needle:?}", path.display());
        }
    }
    assert!(files >= 2);

    // The wrong key opens neither, and damage anywhere is noticed.
    let wrong = || DbKey::parse(&DB_KEY.replace("00", "ff")).unwrap();
    assert!(Store::open(&dir.join("o.db"), wrong()).is_err());
    assert!(verify(&backup, &wrong()).is_err());
    assert_eq!(verify(&backup, &key()).unwrap(), 1);
    let mut bytes = std::fs::read(&backup).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    let damaged = dir.join("damaged.db");
    std::fs::write(&damaged, bytes).unwrap();
    assert!(verify(&damaged, &key()).is_err());

    // Restore it elsewhere, then unlock as a new device would.
    let restored = dir.join("restored.db");
    std::fs::copy(&backup, &restored).unwrap();
    let store = Arc::new(Mutex::new(Store::open(&restored, key()).unwrap()));
    let router = router(Arc::new(App::new(store.clone(), ORIGIN.into(), true)));
    let again = Server { dir: tempfile::tempdir().unwrap(), store, router };
    let session = again.sign_in(&me.account, Uuid::new_v4()).await.unwrap();
    let got: VaultContents =
        again.fetch(&format!("/vaults/{}", me.vault.id), Some(&session.token)).await.unwrap();
    let at = me.vault.accept(Some(&me.checkpoint), got.version, &got.manifest).unwrap();
    assert_eq!(me.vault.open_item(&at, me.item, &got.items[0].sealed).unwrap(), item("Findable password"));
}

#[test]
fn only_our_oldest_backups_are_cleared() {
    let server = Server::start();
    let dir = tempfile::tempdir().unwrap();
    for day in 1..=20 {
        std::fs::write(dir.path().join(format!("obscura-2001-01-{day:02}.db")), "").unwrap();
    }
    std::fs::write(dir.path().join("obscura-before-upgrade.db"), "").unwrap();
    server.store.lock().unwrap().daily_backup(dir.path()).unwrap().unwrap();
    let has = |n: &str| dir.path().join(n).exists();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 15);
    assert!(
        has("obscura-before-upgrade.db") && has("obscura-2001-01-20.db") && !has("obscura-2001-01-07.db")
    );
}

#[test]
fn removing_an_account_removes_everything() {
    let server = Server::start();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (me, them) = runtime.block_on(async { (join(&server).await, join(&server).await) });
    let mut store = server.store.lock().unwrap();
    assert!(store.remove_account(me.account.id).unwrap());
    assert!(!store.remove_account(me.account.id).unwrap());
    let left = store.accounts().unwrap();
    assert_eq!((left.len(), left[0].0, left[0].3), (1, them.account.id, 1));
}

#[tokio::test]
async fn the_web_app_is_optional_and_locked_down() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("wasm")).unwrap();
    std::fs::write(dir.path().join("index.html"), "page").unwrap();
    std::fs::write(dir.path().join("wasm/a.wasm"), "code").unwrap();
    std::fs::write(dir.path().join("notes.txt"), "not for serving").unwrap();
    let server = Server::start();
    let app = App::new(server.store.clone(), ORIGIN.into(), true).with_web(Web::load(dir.path()).unwrap());
    let with = router(Arc::new(app));
    let ask = |router: &Router, method: &str, path: &str| {
        let request = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        router.clone().oneshot(request)
    };
    let page = ask(&with, "GET", "/").await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("script-src 'self'") && policy.contains("frame-ancestors 'none'"));
    assert_eq!(page.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        ask(&with, "GET", "/wasm/a.wasm").await.unwrap().headers()["content-type"],
        "application/wasm"
    );
    for path in ["/notes.txt", "/../o.db", "/%2e%2e/o.db", "/index", "/api/v1/nothing"] {
        assert_eq!(ask(&with, "GET", path).await.unwrap().status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(ask(&with, "POST", "/").await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
    let api = ask(&with, "GET", "/api/v1/devices").await.unwrap();
    assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(api.headers()["content-security-policy"], "default-src 'none'; frame-ancestors 'none'");
    assert_eq!(ask(&server.router, "GET", "/").await.unwrap().status(), StatusCode::NOT_FOUND);
    assert!(Web::load(&dir.path().join("wasm")).is_err());
}

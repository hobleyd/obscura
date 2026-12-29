//! Everything an Obscura client does apart from drawing, networking and
//! storage, which each platform does its own way.
//!
//! The platform saves `Client::profile` after every change and makes the
//! requests; this decides what they say and whether to believe the answers.

pub mod android;
pub mod facade;
pub mod hints;
pub mod passkeys;

use obscura_core::{
    Error, Result, Uuid,
    account::{Account, AccountRecord, SecretKey, SignInChallenge},
    api::{CommitRequest, NewVault, Register, SignIn, VaultContents, VaultSummary},
    b64,
    item::Item,
    matching::{Match, Proposal, Target},
    secret::{Key, SecretString},
    vault::{Change, Checkpoint, Commit, Vault},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What a device keeps on disk. The vault's contents, unsent changes and the
/// session are sealed; the secret key is not, so the disk itself should be
/// encrypted, and platforms with a keychain must keep that one field there.
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub server: String,
    pub record: AccountRecord,
    pub secret_key: SecretString,
    pub device: Uuid,
    pub device_name: String,
    pub vault: Cached,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Cached {
    pub id: Uuid,
    #[serde(with = "b64")]
    wrapped_key: Vec<u8>,
    /// 0 before the first sync.
    version: u64,
    #[serde(with = "b64")]
    manifest: Vec<u8>,
    items: BTreeMap<Uuid, Sealed>,
    #[serde(with = "b64")]
    pending: Vec<u8>,
    #[serde(with = "b64")]
    token: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
struct Sealed(#[serde(with = "b64")] Vec<u8>);

/// A change not yet on the server.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Pending {
    id: Uuid,
    /// None deletes it.
    item: Option<Item>,
    /// The revision it was made from; 0 for a new item.
    base: u64,
}

pub struct Client {
    profile: Profile,
    account: Account,
    vault: Vault,
    seen: Option<Checkpoint>,
    items: BTreeMap<Uuid, Item>,
    pending: Vec<Pending>,
    sending: Option<(Commit, Vec<Pending>)>,
}

/// A line in a list. No secrets.
#[derive(Clone, Debug, Serialize)]
pub struct Row {
    pub id: Uuid,
    pub title: String,
    pub username: String,
    /// 2 belongs here, 1 needs confirming, 0 doesn't.
    pub matches: u8,
    pub password: bool,
    pub totp: bool,
    pub passkey: bool,
}

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Synced {
    /// Changes made here and elsewhere at once: both versions were kept.
    pub conflicts: usize,
}

const PENDING: &str = "pending";
const TOKEN: &str = "token";

impl Client {
    /// A new account. Send the `Register`, and keep nothing if it's refused.
    pub fn create(
        server: &str,
        invite: &str,
        password: &SecretString,
        device_name: &str,
    ) -> Result<(Self, Register)> {
        let server = obscura_core::api::origin(server)?;
        let secret = SecretKey::generate();
        let (account, record) = Account::create(password, &secret)?;
        let key = Key::generate();
        let id = Uuid::new_v4();
        let wrapped_key = account.wrap_vault_key(id, &key);
        let vault = Vault::new(id, key);
        let first = vault.commit(None, &[])?;
        let register = Register {
            invite: invite.trim().into(),
            record: record.clone(),
            vault: NewVault { id, wrapped_key: wrapped_key.clone(), first: (&first).into() },
        };
        let mut client =
            Self::assemble(server, record, &secret, account, device_name, id, wrapped_key, vault);
        client.profile.vault.version = first.version;
        client.profile.vault.manifest = first.manifest;
        client.seen = Some(first.checkpoint);
        client.store_pending()?;
        Ok((client, register))
    }

    /// A new device for an existing account, step one: check the password and
    /// answer a sign-in challenge, to be allowed to ask for the vaults.
    pub fn join(
        server: &str,
        record: AccountRecord,
        secret_key: &str,
        password: &SecretString,
        device_name: &str,
    ) -> Result<Joining> {
        let secret = SecretKey::from_text(secret_key)?;
        let account = Account::unlock(&record, password, &secret)?;
        Ok(Joining {
            server: obscura_core::api::origin(server)?,
            record,
            secret,
            account,
            device: Uuid::new_v4(),
            device_name: device_name.into(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        server: String,
        record: AccountRecord,
        secret: &SecretKey,
        account: Account,
        device_name: &str,
        id: Uuid,
        wrapped_key: Vec<u8>,
        vault: Vault,
    ) -> Self {
        let cached = Cached {
            id,
            wrapped_key,
            version: 0,
            manifest: vec![],
            items: BTreeMap::new(),
            pending: vec![],
            token: vec![],
        };
        let profile = Profile {
            server,
            record,
            secret_key: secret.to_text(),
            device: Uuid::new_v4(),
            device_name: device_name.into(),
            vault: cached,
        };
        Self { profile, account, vault, seen: None, items: BTreeMap::new(), pending: vec![], sending: None }
    }

    /// Works offline: everything needed is in the profile.
    pub fn unlock(profile: Profile, password: &SecretString) -> Result<Self> {
        let secret = SecretKey::from_text(profile.secret_key.expose())?;
        let account = Account::unlock(&profile.record, password, &secret)?;
        Self::load(profile, account)
    }

    /// From `session`, for a client that was unloaded while unlocked.
    pub fn resume(profile: Profile, session: &[u8]) -> Result<Self> {
        let account = Account::from_session(profile.record.account, session)?;
        Self::load(profile, account)
    }

    /// Whether this is the master password, without unlocking anything.
    pub fn check_password(&self, password: &SecretString) -> bool {
        SecretKey::from_text(self.profile.secret_key.expose())
            .and_then(|secret| Account::unlock(&self.profile.record, password, &secret))
            .is_ok()
    }

    fn load(profile: Profile, account: Account) -> Result<Self> {
        let cached = &profile.vault;
        let vault = Vault::new(cached.id, account.unwrap_vault_key(cached.id, &cached.wrapped_key)?);
        let (mut seen, mut items) = (None, BTreeMap::new());
        if cached.version > 0 {
            let at = vault.accept(None, cached.version, &cached.manifest)?;
            items = open_all(&vault, &at, &cached.items)?;
            seen = Some(at);
        }
        let pending = if cached.pending.is_empty() {
            vec![]
        } else {
            let json = vault.open_local(PENDING, &cached.pending)?;
            serde_json::from_slice(&json).map_err(|_| Error::Invalid("unsent changes"))?
        };
        Ok(Self { profile, account, vault, seen, items, pending, sending: None })
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The unlocked keys. Memory only, never disk.
    pub fn session(&self) -> zeroize::Zeroizing<Vec<u8>> {
        self.account.to_session()
    }

    // ---- signing in ----

    pub fn sign_in(&self, nonce: &[u8]) -> Result<SignIn> {
        sign_in(&self.account, &self.profile.server, self.profile.device, &self.profile.device_name, nonce)
    }

    pub fn set_token(&mut self, token: &str) {
        self.profile.vault.token = self.vault.seal_local(TOKEN, token.as_bytes());
    }

    pub fn token(&self) -> Option<SecretString> {
        let token = self.vault.open_local(TOKEN, &self.profile.vault.token).ok()?;
        Some(SecretString::new(std::str::from_utf8(&token).ok()?))
    }

    // ---- syncing ----

    /// Ask the server for what changed after this.
    pub fn version(&self) -> u64 {
        self.profile.vault.version
    }

    /// Takes in the server's answer, or refuses all of it.
    pub fn apply(&mut self, got: VaultContents) -> Result<Synced> {
        let at = self.vault.accept(self.seen.as_ref(), got.version, &got.manifest)?;
        let mut sealed = self.profile.vault.items.clone();
        sealed.extend(got.items.into_iter().map(|i| (i.id, Sealed(i.sealed))));
        sealed.retain(|id, _| at.manifest.items.contains_key(id));
        let items = open_all(&self.vault, &at, &sealed)?;

        let mut conflicts = 0;
        let mut pending = Vec::new();
        for mut p in std::mem::take(&mut self.pending) {
            let now = at.manifest.items.get(&p.id).map_or(0, |e| e.revision);
            if now != p.base {
                match (&mut p.item, items.get(&p.id)) {
                    // Already there: we sent it and never heard back.
                    (Some(mine), Some(theirs)) if mine == theirs => continue,
                    (Some(mine), Some(_)) => {
                        mine.title.push_str(" (conflicting copy)");
                        p.id = Uuid::new_v4();
                        p.base = 0;
                        conflicts += 1;
                    }
                    // Deleted elsewhere but changed here: the change wins.
                    (Some(_), None) => p.base = 0,
                    // Changed elsewhere but deleted here: likewise.
                    (None, Some(_)) => {
                        conflicts += 1;
                        continue;
                    }
                    (None, None) => continue,
                }
            }
            pending.push(p);
        }
        self.pending = pending;
        self.profile.vault.version = got.version;
        self.profile.vault.manifest = got.manifest;
        self.profile.vault.items = sealed;
        self.items = items;
        self.seen = Some(at);
        self.sending = None;
        self.store_pending()?;
        Ok(Synced { conflicts })
    }

    pub fn unsent(&self) -> usize {
        self.pending.len()
    }

    /// The unsent changes, if any. Then call `committed`, or on a conflict
    /// `apply` what the server has and ask again.
    pub fn commit(&mut self) -> Result<Option<CommitRequest>> {
        if self.pending.is_empty() || self.seen.is_none() {
            return Ok(None);
        }
        let changes: Vec<_> = self
            .pending
            .iter()
            .map(|p| match &p.item {
                Some(item) => Change::Put(p.id, item),
                None => Change::Delete(p.id),
            })
            .collect();
        let commit = self.vault.commit(self.seen.as_ref(), &changes)?;
        let request = (&commit).into();
        self.sending = Some((commit, self.pending.clone()));
        Ok(Some(request))
    }

    pub fn committed(&mut self) -> Result<()> {
        let (commit, sent) = self.sending.take().ok_or(Error::Invalid("commit"))?;
        let cached = &mut self.profile.vault;
        cached.version = commit.version;
        cached.manifest = commit.manifest;
        cached.items.extend(commit.items.into_iter().map(|(id, sealed)| (id, Sealed(sealed))));
        for p in &sent {
            match &p.item {
                Some(item) => drop(self.items.insert(p.id, item.clone())),
                None => {
                    self.items.remove(&p.id);
                    cached.items.remove(&p.id);
                }
            }
        }
        // Anything changed again while it was being sent is still to go.
        self.pending.retain(|p| !sent.contains(p));
        for p in &mut self.pending {
            p.base = commit.checkpoint.manifest.items.get(&p.id).map_or(0, |e| e.revision);
        }
        self.seen = Some(commit.checkpoint);
        self.store_pending()
    }

    fn store_pending(&mut self) -> Result<()> {
        self.profile.vault.pending = if self.pending.is_empty() {
            vec![]
        } else {
            let json = serde_json::to_vec(&self.pending).map_err(|_| Error::Invalid("unsent changes"))?;
            self.vault.seal_local(PENDING, &zeroize::Zeroizing::new(json))
        };
        Ok(())
    }

    // ---- items ----

    pub fn get(&self, id: Uuid) -> Option<&Item> {
        match self.pending.iter().find(|p| p.id == id) {
            Some(p) => p.item.as_ref(),
            None => self.items.get(&id),
        }
    }

    pub fn all(&self) -> impl Iterator<Item = (Uuid, &Item)> {
        let synced = self.items.iter().filter(|(id, _)| !self.pending.iter().any(|p| p.id == **id));
        let unsent = self.pending.iter().filter_map(|p| Some((p.id, p.item.as_ref()?)));
        synced.map(|(id, item)| (*id, item)).chain(unsent)
    }

    fn change(&mut self, id: Uuid, item: Option<Item>) -> Result<()> {
        match self.pending.iter_mut().find(|p| p.id == id) {
            Some(p) => p.item = item,
            None => {
                let base =
                    self.seen.as_ref().and_then(|s| s.manifest.items.get(&id)).map_or(0, |e| e.revision);
                self.pending.push(Pending { id, item, base });
            }
        }
        // Made and deleted before the server ever heard of it.
        self.pending.retain(|p| p.item.is_some() || p.base != 0);
        self.store_pending()
    }

    /// Saves a new item, or a new version of one, keeping any password it replaces.
    pub fn save(&mut self, id: Option<Uuid>, mut item: Item, now: u64) -> Result<Uuid> {
        if let Some(old) = id.and_then(|id| self.get(id)) {
            let new = std::mem::replace(&mut item.password, old.password.clone());
            item.password_history = old.password_history.clone();
            item.created = old.created;
            item.set_password(new, now);
        } else if item.created == 0 {
            item.created = now;
        }
        item.modified = now;
        let id = id.unwrap_or_else(Uuid::new_v4);
        self.change(id, Some(item))?;
        Ok(id)
    }

    /// As they are, dates and all.
    pub fn import(&mut self, items: Vec<Item>) -> Result<()> {
        self.pending.extend(items.into_iter().map(|i| Pending {
            id: Uuid::new_v4(),
            item: Some(i),
            base: 0,
        }));
        self.store_pending()
    }

    pub fn delete(&mut self, id: Uuid) -> Result<()> {
        self.get(id).ok_or(Error::Invalid("item"))?;
        self.change(id, None)
    }

    /// Those for `target` first, then by title.
    pub fn list(&self, target: Option<&Target>, search: &str) -> Vec<Row> {
        let words: Vec<String> = search.split_whitespace().map(str::to_lowercase).collect();
        let mut rows: Vec<Row> = self
            .all()
            .filter(|(_, item)| {
                let mut text = format!("{} {}", item.title, item.username).to_lowercase();
                for a in &item.associations {
                    text.push(' ');
                    text.push_str(a.name());
                }
                words.iter().all(|w| text.contains(w))
            })
            .map(|(id, item)| Row {
                id,
                title: item.title.clone(),
                username: item.username.clone(),
                matches: target.map_or(0, |t| item.matches(t) as u8),
                password: !item.password.is_empty(),
                totp: !item.totp.is_empty(),
                passkey: !item.passkeys.is_empty(),
            })
            .collect();
        rows.sort_by_cached_key(|r| {
            (std::cmp::Reverse(r.matches), r.title.to_lowercase(), r.username.clone())
        });
        rows
    }

    /// The offer to make when an item is used where it doesn't belong.
    pub fn propose(&self, id: Uuid, target: &Target) -> Result<Option<Proposal>> {
        Ok(self.get(id).ok_or(Error::Invalid("item"))?.propose(target))
    }

    /// Accepts what `propose` offers for the same item and target.
    pub fn associate(&mut self, id: Uuid, target: &Target, now: u64) -> Result<()> {
        let mut item = self.get(id).ok_or(Error::Invalid("item"))?.clone();
        if let Some(proposal) = item.propose(target) {
            item.accept(proposal, now);
            self.change(id, Some(item))?;
        }
        Ok(())
    }

    pub fn is_for(&self, id: Uuid, target: &Target) -> bool {
        self.get(id).is_some_and(|i| i.matches(target) == Match::Yes)
    }
}

/// Every item the manifest lists must be there, and be the one it lists.
fn open_all(vault: &Vault, at: &Checkpoint, sealed: &BTreeMap<Uuid, Sealed>) -> Result<BTreeMap<Uuid, Item>> {
    at.manifest
        .items
        .keys()
        .map(|id| {
            let sealed = sealed.get(id).ok_or(Error::ManifestMismatch)?;
            Ok((*id, vault.open_item(at, *id, &sealed.0)?))
        })
        .collect()
}

fn sign_in(account: &Account, server: &str, device: Uuid, name: &str, nonce: &[u8]) -> Result<SignIn> {
    let challenge = SignInChallenge {
        origin: server.into(),
        device,
        nonce: nonce.try_into().map_err(|_| Error::Invalid("challenge"))?,
    };
    Ok(SignIn {
        account: account.id,
        device,
        device_name: name.into(),
        nonce: nonce.to_vec(),
        signature: account.sign_in(&challenge).to_vec(),
    })
}

/// A device whose password was right, waiting to hear which vault it has.
pub struct Joining {
    server: String,
    record: AccountRecord,
    secret: SecretKey,
    account: Account,
    device: Uuid,
    device_name: String,
}

impl Joining {
    pub fn account(&self) -> Uuid {
        self.account.id
    }

    pub fn device(&self) -> Uuid {
        self.device
    }

    pub fn sign_in(&self, nonce: &[u8]) -> Result<SignIn> {
        sign_in(&self.account, &self.server, self.device, &self.device_name, nonce)
    }

    /// Then `apply` the vault's contents.
    pub fn finish(self, vault: &VaultSummary, token: &str) -> Result<Client> {
        let key = self.account.unwrap_vault_key(vault.id, &vault.wrapped_key)?;
        let mut client = Client::assemble(
            self.server,
            self.record,
            &self.secret,
            self.account,
            &self.device_name,
            vault.id,
            vault.wrapped_key.clone(),
            Vault::new(vault.id, key),
        );
        client.profile.device = self.device;
        client.set_token(token);
        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obscura_core::api::SealedItem;

    /// Behaves as the real one does (which its own tests check).
    #[derive(Default)]
    struct Server {
        version: u64,
        manifest: Vec<u8>,
        items: BTreeMap<Uuid, (u64, Vec<u8>)>,
    }

    impl Server {
        fn take(&mut self, c: CommitRequest) -> bool {
            if c.version != self.version + 1 {
                return false;
            }
            self.version = c.version;
            self.manifest = c.manifest;
            c.deleted.iter().for_each(|id| drop(self.items.remove(id)));
            self.items.extend(c.items.into_iter().map(|i| (i.id, (c.version, i.sealed))));
            true
        }
        fn since(&self, version: u64) -> VaultContents {
            let items = self.items.iter().filter(|(_, (v, _))| *v > version);
            VaultContents {
                version: self.version,
                manifest: self.manifest.clone(),
                items: items
                    .map(|(id, (_, sealed))| SealedItem { id: *id, sealed: sealed.clone() })
                    .collect(),
            }
        }
        fn sync(&mut self, c: &mut Client) -> Synced {
            let synced = c.apply(self.since(c.version())).unwrap();
            if let Some(request) = c.commit().unwrap() {
                assert!(self.take(request));
                c.committed().unwrap();
            }
            synced
        }
    }

    fn pw(s: &str) -> SecretString {
        SecretString::new(s)
    }
    fn item(title: &str, password: &str) -> Item {
        Item { title: title.into(), password: pw(password), ..Item::default() }
    }
    fn titles(c: &Client) -> Vec<String> {
        c.list(None, "").into_iter().map(|r| r.title).collect()
    }
    /// As if the program had closed: through JSON, and the password again.
    fn reopen(c: Client) -> Client {
        let json = serde_json::to_string(c.profile()).unwrap();
        Client::unlock(serde_json::from_str(&json).unwrap(), &pw("m")).unwrap()
    }

    fn two_devices() -> (Server, Client, Client) {
        let mut server = Server::default();
        let (mut a, register) = Client::create("https://v.example/", "code", &pw("m"), "A").unwrap();
        assert!(server.take(register.vault.first));
        server.sync(&mut a);
        let key = a.profile.secret_key.expose().to_owned();
        let joining = Client::join("https://v.example", register.record, &key, &pw("m"), "B").unwrap();
        let summary =
            VaultSummary { id: register.vault.id, wrapped_key: register.vault.wrapped_key, version: 1 };
        let mut b = joining.finish(&summary, "token").unwrap();
        server.sync(&mut b);
        (server, a, b)
    }

    #[test]
    fn devices_sync_and_the_cache_opens_offline() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p1"), 10).unwrap();
        server.sync(&mut a);
        server.sync(&mut b);
        let b = reopen(b);
        assert_eq!(b.get(id).unwrap().password, pw("p1"));
        assert_eq!(b.token().unwrap(), pw("token"));
        let resumed = Client::resume(b.profile.clone(), &b.session()).unwrap();
        assert_eq!(titles(&resumed), ["One"]);
        assert!(b.check_password(&pw("m")) && !b.check_password(&pw("x")));
        assert!(Client::unlock(b.profile.clone(), &pw("x")).is_err());
    }

    #[test]
    fn changes_made_offline_survive_a_restart_and_go_later() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p1"), 10).unwrap();
        a.save(Some(id), item("One", "p2"), 11).unwrap();
        let gone = a.save(None, item("Never sent", ""), 11).unwrap();
        a.delete(gone).unwrap();
        let mut a = reopen(a);
        assert_eq!(a.unsent(), 1);
        server.sync(&mut a);
        assert_eq!(a.unsent(), 0);
        server.sync(&mut b);
        let got = b.get(id).unwrap();
        assert_eq!((got.password.clone(), got.password_history[0].password.clone()), (pw("p2"), pw("p1")));
        assert_eq!((got.created, got.modified), (10, 11));

        b.delete(id).unwrap();
        server.sync(&mut b);
        server.sync(&mut a);
        assert!(titles(&reopen(a)).is_empty());
    }

    #[test]
    fn a_conflict_keeps_both() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p"), 1).unwrap();
        server.sync(&mut a);
        server.sync(&mut b);
        a.save(Some(id), item("One", "from a"), 2).unwrap();
        b.save(Some(id), item("One", "from b"), 2).unwrap();
        server.sync(&mut a);
        // b sends without looking first, is refused, and looks.
        let request = b.commit().unwrap().unwrap();
        assert!(!server.take(request));
        assert_eq!(server.sync(&mut b).conflicts, 1);
        server.sync(&mut a);
        for c in [&a, &b] {
            assert_eq!(titles(c), ["One", "One (conflicting copy)"]);
            assert_eq!(c.get(id).unwrap().password, pw("from a"));
        }

        // Deleted in one place and changed in the other: never lost.
        a.delete(id).unwrap();
        b.save(Some(id), item("One", "again"), 3).unwrap();
        server.sync(&mut b);
        assert_eq!(server.sync(&mut a).conflicts, 1);
        assert_eq!(a.get(id).unwrap().password, pw("again"));
        a.save(Some(id), item("One", "more"), 4).unwrap();
        b.delete(id).unwrap();
        server.sync(&mut b);
        server.sync(&mut a);
        server.sync(&mut b);
        assert_eq!(b.get(id).unwrap().password, pw("more"));
    }

    #[test]
    fn a_commit_whose_answer_was_lost_is_not_repeated() {
        let (mut server, mut a, _) = two_devices();
        a.save(None, item("One", "p"), 1).unwrap();
        let request = a.commit().unwrap().unwrap();
        assert!(server.take(request));
        let mut a = reopen(a);
        assert_eq!(server.sync(&mut a).conflicts, 0);
        assert_eq!((titles(&a), a.unsent()), (vec!["One".to_string()], 0));
    }

    #[test]
    fn a_change_made_while_sending_is_kept() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p1"), 1).unwrap();
        let request = a.commit().unwrap().unwrap();
        a.save(Some(id), item("One", "p2"), 2).unwrap();
        assert!(server.take(request));
        a.committed().unwrap();
        assert_eq!(a.unsent(), 1);
        assert_eq!(server.sync(&mut a).conflicts, 0);
        server.sync(&mut b);
        assert_eq!(b.get(id).unwrap().password, pw("p2"));
    }

    #[test]
    fn a_dishonest_server_is_refused_and_changes_nothing() {
        let (mut server, mut a, _) = two_devices();
        let old = server.since(0);
        let id = a.save(None, item("One", "p1"), 1).unwrap();
        server.sync(&mut a);
        let first = server.since(0);
        a.save(Some(id), item("One", "p2"), 2).unwrap();
        server.sync(&mut a);
        assert_eq!(a.apply(old).unwrap_err(), Error::Rollback);

        // One item left out, and one swapped for its older self.
        let (_, mut fresh) = (a.save(Some(id), item("One", "p3"), 3), reopen(a));
        let request = fresh.commit().unwrap().unwrap();
        assert!(server.take(request));
        let mut withheld = server.since(2);
        withheld.items.clear();
        assert_eq!(fresh.apply(withheld).unwrap_err(), Error::ManifestMismatch);
        let mut swapped = server.since(2);
        swapped.items = first.items;
        assert_eq!(fresh.apply(swapped).unwrap_err(), Error::ManifestMismatch);
        assert_eq!((fresh.get(id).unwrap().password.clone(), fresh.unsent()), (pw("p3"), 1));
        assert!(fresh.apply(server.since(2)).is_ok());
    }

    #[test]
    fn lists_what_belongs_here_first() {
        let (_, mut a, _) = two_devices();
        let mut here = item("Zed", "p");
        here.associations
            .push(obscura_core::matching::Association::website("example.com", Default::default()).unwrap());
        let id = a.save(None, here, 1).unwrap();
        let other = a.save(None, item("Alpha", "p"), 1).unwrap();
        let at = Target::web("https://www.example.com/login").unwrap();
        let rows = a.list(Some(&at), "");
        assert_eq!(rows.iter().map(|r| (r.id, r.matches)).collect::<Vec<_>>(), [(id, 2), (other, 0)]);
        assert_eq!(a.list(None, "example ZED").len(), 1);
        assert!(!a.is_for(other, &at));
        assert_eq!(a.propose(other, &at).unwrap().unwrap().display, "www.example.com");
        a.associate(other, &at, 5).unwrap();
        assert!(a.is_for(other, &at));
    }

    #[test]
    fn the_profile_on_disk_shows_no_contents() {
        let (mut server, mut a, _) = two_devices();
        a.save(None, item("Findable", "hunter2"), 1).unwrap();
        a.set_token("sessiontoken");
        let unsent = serde_json::to_string(a.profile()).unwrap();
        server.sync(&mut a);
        let sent = serde_json::to_string(a.profile()).unwrap();
        for text in ["Findable", "hunter2", "sessiontoken"] {
            assert!(!unsent.contains(text) && !sent.contains(text));
        }
    }
}

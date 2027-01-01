//! `Client` for programs in other languages (the browser extensions through
//! obscura-wasm, the phone apps through obscura-ffi), so that they all follow
//! the same rules. Structured values cross as JSON; `now` is Unix seconds.
//!
//! `at` says where something is wanted: a page's address, `ios:` and an App ID,
//! or `android:package:` and its signers' SHA-256s. It must come from the
//! browser or the system.

use crate::{
    Client, Joining, Plan,
    hints::{self, Hint},
    passkeys::{NewPasskey, Registered, Signed},
};
use data_encoding::BASE64;
use obscura_core::{
    Uuid,
    account::AccountRecord,
    api::Challenge,
    generate::{self, Recipe},
    item::Item,
    matching::{Association, Scope, Target},
    secret::SecretString,
    totp::Totp,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::HashMap;

/// What to show the person. Never holds a secret.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Failure(String);

impl Failure {
    fn new(text: &str) -> Self {
        Self(text.into())
    }
}

impl From<obscura_core::Error> for Failure {
    fn from(e: obscura_core::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<obscura_import::Error> for Failure {
    fn from(e: obscura_import::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<serde_json::Error> for Failure {
    /// serde's message can quote the text, which may be a secret.
    fn from(_: serde_json::Error) -> Self {
        Self::new("unexpected data")
    }
}

pub type Outcome<T> = Result<T, Failure>;

fn to_json(value: &impl Serialize) -> Outcome<String> {
    Ok(serde_json::to_string(value)?)
}

fn from_json<T: DeserializeOwned>(text: &str) -> Outcome<T> {
    Ok(serde_json::from_str(text)?)
}

fn uuid(text: &str) -> Outcome<Uuid> {
    Uuid::parse_str(text.trim()).map_err(|_| Failure::new("that is not a valid id"))
}

/// Pages Obscura can't fill, such as about:blank, are nobody's.
fn target(at: &str) -> Option<Target> {
    need(at).ok()
}

fn uuids(json: &str) -> Outcome<Vec<Uuid>> {
    from_json::<Vec<String>>(json)?.iter().map(|id| uuid(id)).collect()
}

fn need(at: &str) -> Outcome<Target> {
    Ok(if let Some(app) = at.strip_prefix("ios:") {
        Target::ios(app)
    } else if let Some(app) = at.strip_prefix("android:") {
        Target::android(app)
    } else {
        Target::web(at)?
    })
}

/// Items, codes, and which existing item each code seems to belong to.
type Import = (Vec<Item>, Vec<Totp>);

pub struct Obscura {
    client: Client,
    register: Option<String>,
    import: Option<Import>,
}

impl From<Client> for Obscura {
    fn from(client: Client) -> Self {
        Self { client, register: None, import: None }
    }
}

impl Obscura {
    /// `breaches` is the answer to `breach_query`.
    pub fn create(
        server: &str,
        invite: &str,
        password: &SecretString,
        breaches: &str,
        device: &str,
    ) -> Outcome<Obscura> {
        let (client, register) = Client::create(server, invite, password, breaches, device)?;
        Ok(Self { client, register: Some(to_json(&register)?), import: None })
    }

    /// The registration to send, once.
    pub fn register(&mut self) -> Option<String> {
        self.register.take()
    }

    pub fn unlock(profile: &str, password: &SecretString) -> Outcome<Obscura> {
        Ok(Client::unlock(from_json(profile)?, password)?.into())
    }

    pub fn resume(profile: &str, session: &str) -> Outcome<Obscura> {
        let session = BASE64.decode(session.as_bytes()).map_err(|_| Failure::new("unexpected data"))?;
        Ok(Client::resume(from_json(profile)?, &session)?.into())
    }

    pub fn check_password(&self, password: &SecretString) -> bool {
        self.client.check_password(password)
    }

    pub fn profile(&self) -> Outcome<String> {
        to_json(self.client.profile())
    }

    /// The profile without its secret key, and that key, for platforms with a
    /// keychain to put it in. `whole` puts them back together.
    pub fn parts(&self) -> Outcome<(String, String)> {
        let mut profile = self.client.profile().clone();
        let secret = std::mem::take(&mut profile.secret_key);
        Ok((to_json(&profile)?, secret.expose().to_owned()))
    }

    pub fn session(&self) -> String {
        BASE64.encode(&self.client.session())
    }

    /// Everything a new device needs besides the password.
    pub fn kit(&self) -> String {
        let p = self.client.profile();
        json!({ "server": p.server, "account": p.record.account, "secret_key": p.secret_key }).to_string()
    }

    pub fn challenge(&self) -> String {
        let p = self.client.profile();
        json!({ "account": p.record.account, "device": p.device }).to_string()
    }

    pub fn sign_in(&self, challenge: &str) -> Outcome<String> {
        to_json(&self.client.sign_in(&from_json::<Challenge>(challenge)?.nonce)?)
    }

    pub fn set_token(&mut self, token: &str) {
        self.client.set_token(token);
    }

    pub fn token(&self) -> Option<String> {
        self.client.token().map(|t| t.expose().to_owned())
    }

    pub fn vault(&self) -> String {
        self.client.profile().vault.id.to_string()
    }

    pub fn version(&self) -> u64 {
        self.client.version()
    }

    pub fn unsent(&self) -> usize {
        self.client.unsent()
    }

    /// How many conflicts there were.
    pub fn apply(&mut self, contents: &str) -> Outcome<usize> {
        Ok(self.client.apply(from_json(contents)?)?.conflicts)
    }

    pub fn commit(&mut self) -> Outcome<Option<String>> {
        self.client.commit()?.map(|c| to_json(&c)).transpose()
    }

    pub fn committed(&mut self) -> Outcome<()> {
        Ok(self.client.committed()?)
    }

    // ---- new keys, and other devices ----

    /// Whether the server's account record is the one this device knows. If not,
    /// the keys were changed on another, and only `Join::renew` will do.
    pub fn is_current(&self, record: &str) -> Outcome<bool> {
        Ok(self.client.is_current(&from_json(record)?))
    }

    /// See `Client::plan`. The answer holds secrets: memory only.
    pub fn plan(
        &self,
        current: &SecretString,
        new: &SecretString,
        breaches: &str,
        new_secret_key: bool,
    ) -> Outcome<String> {
        to_json(&self.client.plan(current, new, breaches, new_secret_key)?)
    }

    /// The kit as it will be, to show first if the secret key is new.
    pub fn planned_kit(&self, plan: &str) -> Outcome<String> {
        let mut kit: Value = from_json(&self.kit())?;
        kit["secret_key"] = from_json::<Plan>(plan)?.secret_key.expose().into();
        Ok(kit.to_string())
    }

    /// The change to send, answering a fresh challenge.
    pub fn rotate(&mut self, plan: &str, challenge: &str) -> Outcome<String> {
        let nonce = from_json::<Challenge>(challenge)?.nonce;
        to_json(&self.client.rotate(&from_json(plan)?, &nonce)?)
    }

    pub fn rotated(&mut self) -> Outcome<()> {
        Ok(self.client.rotated()?)
    }

    /// Takes in the server's list of devices. True if that needs saving.
    pub fn saw_devices(&mut self, devices: &str) -> Outcome<bool> {
        Ok(self.client.saw_devices(from_json(devices)?)?)
    }

    pub fn new_devices(&self) -> Outcome<String> {
        to_json(&self.client.new_devices())
    }

    pub fn know_device(&mut self, id: &str) -> Outcome<()> {
        Ok(self.client.know_device(uuid(id)?)?)
    }

    pub fn list(&self, at: &str, search: &str) -> Outcome<String> {
        to_json(&self.client.list(target(at).as_ref(), search))
    }

    /// Without its passkeys' private keys, which nothing outside needs.
    pub fn get(&self, id: &str) -> Outcome<String> {
        let item = self.client.get(uuid(id)?).ok_or_else(|| Failure::new("no such item"))?;
        let mut value = serde_json::to_value(item)?;
        if !item.folder.is_empty() {
            value["folder"] = self.client.folder_of(item).into();
        }
        for passkey in value["passkeys"].as_array_mut().into_iter().flatten() {
            passkey.as_object_mut().map(|p| p.remove("private_key"));
        }
        Ok(value.to_string())
    }

    /// An item as `get` gives it, changed. Passkeys can be dropped, not altered.
    pub fn save(&mut self, id: Option<&str>, item: &str, now: u64) -> Outcome<String> {
        let id = id.map(uuid).transpose()?;
        let mut value: Value = from_json(item)?;
        let kept: Vec<String> = value["passkeys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| Some(p["credential_id"].as_str()?.to_owned()))
            .collect();
        value.as_object_mut().map(|v| v.remove("passkeys"));
        let mut item: Item = serde_json::from_value(value)?;
        if let Some(old) = id.and_then(|id| self.client.get(id)) {
            item.passkeys =
                old.passkeys.iter().filter(|p| kept.contains(&p.credential_id)).cloned().collect();
        }
        Ok(self.client.save(id, item, now)?.to_string())
    }

    /// `ids` is a JSON list.
    pub fn delete(&mut self, ids: &str) -> Outcome<()> {
        let ids = uuids(ids)?;
        Ok(self.client.delete_all(&ids)?)
    }

    /// How new passwords are made, on every device: as `recipe` gives it.
    pub fn recipe(&self) -> Outcome<String> {
        to_json(&self.client.recipe())
    }

    pub fn set_recipe(&mut self, recipe: &str, now: u64) -> Outcome<()> {
        Ok(self.client.set_recipe(from_json(recipe)?, now)?)
    }

    /// Folders in use, by name, then some to start with, whose `count` is 0.
    pub fn folders(&self) -> Outcome<String> {
        let mut folders = self.client.folders();
        for name in ["Banking", "Home", "Shopping", "Social", "Work"] {
            if !folders.iter().any(|(used, _)| used.eq_ignore_ascii_case(name)) {
                folders.push((name.into(), 0));
            }
        }
        let folders: Vec<Value> =
            folders.iter().map(|(name, count)| json!({ "name": name, "count": count })).collect();
        to_json(&folders)
    }

    /// `ids` is a JSON list. An empty `folder` takes them out of theirs.
    pub fn file(&mut self, ids: &str, folder: &str, now: u64) -> Outcome<()> {
        Ok(self.client.file(&uuids(ids)?, folder, now)?)
    }

    /// An empty `to` takes the folder away and keeps what was in it.
    pub fn rename_folder(&mut self, from: &str, to: &str, now: u64) -> Outcome<()> {
        Ok(self.client.rename_folder(from, to, now)?)
    }

    pub fn is_for(&self, id: &str, at: &str) -> Outcome<bool> {
        let id = uuid(id)?;
        Ok(target(at).is_some_and(|t| self.client.is_for(id, &t)))
    }

    /// The offer to add this page to the item, or None if it's there already.
    pub fn propose(&self, id: &str, at: &str) -> Outcome<Option<String>> {
        self.client.propose(uuid(id)?, &need(at)?)?.map(|p| to_json(&p)).transpose()
    }

    pub fn associate(&mut self, id: &str, at: &str, now: u64) -> Outcome<()> {
        Ok(self.client.associate(uuid(id)?, &need(at)?, now)?)
    }

    pub fn codes(&self, id: &str, now: u64) -> Outcome<String> {
        let item = self.client.get(uuid(id)?).ok_or_else(|| Failure::new("no such item"))?;
        let codes: Vec<Value> = item
            .totp
            .iter()
            .filter_map(|t| {
                Some(json!({
                    "code": t.code(now).ok()?, "left": t.seconds_left(now), "period": t.period(), "issuer": t.issuer,
                }))
            })
            .collect();
        to_json(&codes)
    }

    // ---- passkeys ----

    pub fn passkeys(&self, origin: &str, rp_id: &str, allowed: &str) -> Outcome<String> {
        to_json(&self.client.passkeys(origin, rp_id, &from_json::<Vec<String>>(allowed)?)?)
    }

    pub fn passkey_homes(&self, origin: &str) -> Outcome<String> {
        to_json(&self.client.passkey_homes(origin)?)
    }

    pub fn create_passkey(
        &mut self,
        origin: &str,
        request: &str,
        into: Option<&str>,
        verified: bool,
        now: u64,
    ) -> Outcome<String> {
        let into = into.map(uuid).transpose()?;
        to_json(&self.client.create_passkey(
            origin,
            &from_json::<NewPasskey>(request)?,
            into,
            verified,
            now,
        )?)
    }

    pub fn use_passkey(
        &self,
        origin: &str,
        rp_id: &str,
        challenge: &str,
        item: &str,
        credential: &str,
        verified: bool,
    ) -> Outcome<String> {
        to_json(&self.client.use_passkey(origin, rp_id, challenge, uuid(item)?, credential, verified)?)
    }

    /// For systems that check the site and make the client data themselves.
    pub fn register_passkey(
        &mut self,
        request: &NewPasskey,
        into: Option<&str>,
        verified: bool,
        now: u64,
    ) -> Outcome<Registered> {
        let into = into.map(uuid).transpose()?;
        Ok(self.client.register_passkey(request, into, verified, now)?)
    }

    pub fn sign_passkey(
        &self,
        rp_id: &str,
        credential: &str,
        hash: &[u8],
        verified: bool,
    ) -> Outcome<Signed> {
        Ok(self.client.sign_passkey(rp_id, None, credential, hash, verified)?)
    }

    pub fn passkeys_for(&self, rp_id: &str, allowed: &[String]) -> Outcome<String> {
        to_json(&self.client.passkeys_for(rp_id, allowed))
    }

    /// What a system needs to suggest logins by itself: names and places only.
    pub fn identities(&self) -> Outcome<String> {
        let mut found = Vec::new();
        for (id, item) in self.client.all() {
            for a in &item.associations {
                let place = match a {
                    Association::Website { host, port: None, scope: Scope::Site, insecure: false } => {
                        ("domain", a.registrable().unwrap_or(host).to_owned())
                    }
                    Association::Website { host, port, insecure, .. } => {
                        let scheme = if *insecure { "http" } else { "https" };
                        let port = port.map(|p| format!(":{p}")).unwrap_or_default();
                        ("url", format!("{scheme}://{host}{port}"))
                    }
                    Association::IosApp { bundle_id, team_id: Some(team) } => {
                        ("app", format!("{team}.{bundle_id}"))
                    }
                    _ => continue,
                };
                let user = if item.username.is_empty() { &item.title } else { &item.username };
                for (kind, has) in [("password", !item.password.is_empty()), ("code", !item.totp.is_empty())]
                {
                    if has {
                        found.push(json!({ "kind": kind, "item": id, "place": place.0, "at": place.1, "user": user }));
                    }
                }
            }
            for p in &item.passkeys {
                let user = if p.user_name.is_empty() { &item.title } else { &p.user_name };
                let user = crate::passkeys::titled(user, p.replaced.is_some());
                found.push(json!({
                    "kind": "passkey", "item": id, "place": "domain", "at": p.rp_id, "user": user,
                    "credential": p.credential_id, "handle": p.user_handle,
                }));
            }
        }
        to_json(&found)
    }

    /// For `hinted`, while the vault is locked. No secrets, but it does say who
    /// has accounts where: keep it encrypted.
    pub fn hints(&self) -> Outcome<String> {
        to_json(&self.client.hints())
    }

    // ---- importing ----

    /// Reads an export and says what's in it. Nothing is saved until `import`.
    pub fn preview(&mut self, file: &[u8], password: Option<&SecretString>) -> Outcome<String> {
        use obscura_import::{Error, bitwarden, suggest, twofas};
        let password = password.map(SecretString::expose).filter(|p| !p.is_empty());
        let (items, codes, notices) = match bitwarden::read(file, password) {
            Ok((items, notices)) => (items, vec![], notices),
            Err(Error::Format(_)) => match twofas::read(file, password) {
                Ok((codes, notices)) => (vec![], codes, notices),
                Err(Error::Format(_)) => return Err(Failure::new("this is not a Bitwarden or 2FAS export")),
                Err(e) => return Err(e.into()),
            },
            Err(e) => return Err(e.into()),
        };
        let (ids, existing): (Vec<Uuid>, Vec<Item>) =
            self.client.all().map(|(id, i)| (id, i.clone())).unzip();
        let shown: Vec<Value> = codes
            .iter()
            .zip(suggest(&existing, &codes))
            .map(|(c, home)| {
                let name = home.map(|i| format!("{} ({})", existing[i].title, existing[i].username));
                let id = home.map(|i| ids[i].to_string());
                json!({ "issuer": c.issuer, "account": c.account, "home": name, "home_id": id })
            })
            .collect();
        let notices: Vec<Value> =
            notices.iter().map(|n| json!({ "entry": n.entry, "message": n.message })).collect();
        let passkeys: usize = items.iter().map(|i| i.passkeys.len()).sum();
        let summary =
            json!({ "items": items.len(), "passkeys": passkeys, "codes": shown, "notices": notices });
        self.import = Some((items, codes));
        Ok(summary.to_string())
    }

    /// Saves what `preview` read. `homes` maps a code's place in the preview
    /// to the login to put it in, as `{"3": "<item id>"}`: `home_id` from the
    /// preview, or any login the person picked. The rest become items of their own.
    pub fn import(&mut self, homes: &str, now: u64) -> Outcome<usize> {
        let homes: HashMap<usize, String> = from_json(homes)?;
        let codes = self.import.as_ref().map_or(0, |(_, codes)| codes.len());
        // Checked before anything is saved, so a bad choice changes nothing.
        let mut chosen = HashMap::new();
        for (n, id) in homes {
            let id = uuid(&id)?;
            if n >= codes || self.client.get(id).is_none() {
                return Err(Failure::new("no such code or item"));
            }
            chosen.insert(n, id);
        }
        let (mut items, codes) = self.import.take().ok_or_else(|| Failure::new("choose a file first"))?;
        let count = items.len() + codes.len();
        for (n, code) in codes.into_iter().enumerate() {
            match chosen.get(&n) {
                Some(&id) => {
                    let mut item = self.client.get(id).ok_or_else(|| Failure::new("no such item"))?.clone();
                    if !item.totp.contains(&code) {
                        item.totp.push(code);
                        self.client.save(Some(id), item, now)?;
                    }
                }
                None => items.push(Item {
                    title: code.issuer.clone(),
                    username: code.account.clone(),
                    totp: vec![code],
                    created: now,
                    modified: now,
                    ..Item::default()
                }),
            }
        }
        self.client.import(items)?;
        Ok(count)
    }
}

/// The logins for this place exactly, from `hints`.
pub fn hinted(hints: &str, at: &str) -> Outcome<String> {
    let Some(target) = target(at) else { return Ok("[]".into()) };
    to_json(&hints::logins(&from_json::<Vec<Hint>>(hints)?, &target))
}

/// `passkeys_for`, from `hints`.
pub fn hinted_passkeys(hints: &str, rp_id: &str, allowed: &[String]) -> Outcome<String> {
    to_json(&hints::passkeys(&from_json::<Vec<Hint>>(hints)?, rp_id, allowed))
}

/// Whether a site's `/.well-known/assetlinks.json` lets this app, given as
/// `at`, use its passkeys.
pub fn site_trusts(links: &str, app: &str) -> bool {
    target(app).is_some_and(|t| crate::android::site_trusts(links, &t))
}

/// What an Android app's passkey request signs, as JSON.
pub fn app_client_data(create: bool, challenge: &str, app: &str) -> Outcome<String> {
    Ok(crate::android::client_data(create, challenge, &need(app)?)?)
}

/// A new device for an account that exists; see `Client::join`.
pub struct Join(Joining);

impl Join {
    pub fn new(
        server: &str,
        record: &str,
        secret_key: &str,
        password: &SecretString,
        device: &str,
    ) -> Outcome<Join> {
        Ok(Self(Client::join(server, from_json(record)?, secret_key, password, device)?))
    }

    /// For a device that was here before the keys changed, from its whole
    /// profile. `secret_key` is empty if there's no new kit.
    pub fn renew(profile: &str, record: &str, secret_key: &str, password: &SecretString) -> Outcome<Join> {
        let secret_key = Some(secret_key).filter(|s| !s.trim().is_empty());
        Ok(Self(Client::rejoin(from_json(profile)?, from_json(record)?, secret_key, password)?))
    }

    pub fn challenge(&self) -> String {
        json!({ "account": self.0.account(), "device": self.0.device() }).to_string()
    }

    pub fn sign_in(&self, challenge: &str) -> Outcome<String> {
        to_json(&self.0.sign_in(&from_json::<Challenge>(challenge)?.nonce)?)
    }

    pub fn finish(self, vaults: &str, token: &str) -> Outcome<Obscura> {
        let vaults: Vec<obscura_core::api::VaultSummary> = from_json(vaults)?;
        let first = vaults.first().ok_or_else(|| Failure::new("this account has no vault"))?;
        Ok(self.0.finish(first, token)?.into())
    }
}

/// See `Obscura::parts`.
pub fn whole(profile: &str, secret_key: &str) -> Outcome<String> {
    let mut profile: Value = from_json(profile)?;
    profile["secret_key"] = secret_key.into();
    Ok(profile.to_string())
}

pub fn origin(server: &str) -> Outcome<String> {
    Ok(obscura_core::api::origin(server)?)
}

pub fn check_id(id: &str) -> Outcome<String> {
    Ok(uuid(id)?.to_string())
}

/// `Obscura::is_current` for a locked profile, whole or not.
pub fn same_record(profile: &str, record: &str) -> Outcome<bool> {
    let mut profile: Value = from_json(profile)?;
    let known: AccountRecord = serde_json::from_value(profile["record"].take())?;
    Ok(known == from_json(record)?)
}

/// What to ask `https://api.pwnedpasswords.com/range/` about a new master password.
/// Fails if it's weak.
pub fn breach_query(password: &SecretString) -> Outcome<String> {
    Ok(obscura_core::strength::breach_query(password)?)
}

/// The nearest recipe for new passwords that can be followed. Empty for the usual one.
pub fn recipe(text: &str) -> Outcome<String> {
    let wanted = if text.is_empty() { Recipe::default() } else { from_json(text)? };
    to_json(&wanted.tidy())
}

/// A pass phrase, or else a password.
pub fn generate(recipe: &str, phrase: bool) -> Outcome<String> {
    let recipe = if recipe.is_empty() { Recipe::default() } else { from_json(recipe)? };
    let made = if phrase { generate::phrase(&recipe) } else { generate::password(&recipe) };
    Ok(made.expose().to_owned())
}

/// Typed text to the form items hold, or an error to show.
pub fn website(address: &str, exact: bool) -> Outcome<String> {
    to_json(&Association::website(address, if exact { Scope::Host } else { Scope::Site })?)
}

pub fn totp(text: &str) -> Outcome<String> {
    to_json(&Totp::parse(text)?)
}

/// Whether a page may use a relying party id; if not, the browser can say why.
pub fn may_use(origin: &str, rp_id: &str) -> bool {
    target(origin).is_some_and(|t| match t {
        Target::Web(url) => obscura_core::passkey::check_rp_id(&url, rp_id).is_ok(),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw() -> SecretString {
        SecretString::new("lantern gravel mosaic otter")
    }

    fn new() -> Obscura {
        Obscura::create("https://v.example", "x", &pw(), &obscura_core::strength::no_breaches(), "d").unwrap()
    }

    #[test]
    fn private_keys_stay_inside_and_survive_an_edit() {
        let mut o = new();
        let request = NewPasskey {
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            user_id: "dXNlcg".into(),
            user_name: "me".into(),
            display_name: "Me".into(),
            challenge: String::new(),
        };
        let made = o.register_passkey(&request, None, true, 1).unwrap();
        let rows: Vec<Value> = from_json(&o.list("https://example.com", "").unwrap()).unwrap();
        let id = rows[0]["id"].as_str().unwrap().to_owned();
        let item = o.get(&id).unwrap();
        assert!(item.contains(&made.credential_id) && !item.contains("private_key"));
        o.save(Some(&id), &item.replace("Example", "Renamed"), 2).unwrap();
        assert!(o.sign_passkey("example.com", &made.credential_id, &[0; 32], true).is_ok());
        assert!(o.sign_passkey("evil.net", &made.credential_id, &[0; 32], true).is_err());
        assert!(o.sign_passkey("example.com", &made.credential_id, &[0; 31], true).is_err());
        assert!(o.passkeys_for("evil.net", &[]).unwrap() == "[]");
        assert!(!o.identities().unwrap().contains("private_key"));
    }

    #[test]
    fn hints_find_what_the_vault_would_and_hold_no_secrets() {
        let mut o = new();
        let id =
            o.save(None, r#"{"title":"T","username":"me","password":"hunter2","notes":"n0te"}"#, 1).unwrap();
        let app = "android:com.example:AB12";
        o.associate(&id, app, 2).unwrap();
        o.associate(&id, "https://example.com", 2).unwrap();
        let request = NewPasskey {
            rp_id: "example.com".into(),
            rp_name: String::new(),
            user_id: "dXNlcg".into(),
            user_name: "me".into(),
            display_name: "me".into(),
            challenge: String::new(),
        };
        let made = o.register_passkey(&request, Some(&id), true, 3).unwrap();
        let hints = o.hints().unwrap();
        for secret in ["hunter2", "n0te", "private_key"] {
            assert!(!hints.contains(secret));
        }
        for at in ["https://example.com/login", "android:com.example:cd,ab12"] {
            assert!(hinted(&hints, at).unwrap().contains(&id), "{at}");
        }
        for at in
            ["https://evil.net", "http://example.com", "android:com.example:cd", "android:com.example", "x"]
        {
            assert_eq!(hinted(&hints, at).unwrap(), "[]", "{at}");
        }
        assert!(hinted_passkeys(&hints, "example.com", &[]).unwrap().contains(&made.credential_id));
        assert_eq!(hinted_passkeys(&hints, "example.com", &["other".into()]).unwrap(), "[]");
        assert_eq!(hinted_passkeys(&hints, "example.net", &[]).unwrap(), "[]");
    }

    #[test]
    fn the_secret_key_can_be_kept_apart() {
        let o = new();
        let (profile, secret) = o.parts().unwrap();
        assert!(secret.starts_with("OB1-") && !profile.contains(&secret));
        assert!(Obscura::unlock(&profile, &pw()).is_err());
        assert!(Obscura::unlock(&whole(&profile, &secret).unwrap(), &pw()).is_ok());
        assert!(Obscura::resume(&whole(&profile, &secret).unwrap(), &o.session()).is_ok());
    }

    #[test]
    fn new_passwords_follow_the_recipe() {
        let usual = recipe("").unwrap();
        assert_eq!(usual, r##"{"length":20,"symbols":"!#$%&*+-=?@^_","words":5,"separator":"-"}"##);
        assert_eq!(recipe(r#"{"length":30}"#).unwrap(), usual.replace("20", "30"));
        for bad in ["x", r#"{"length":-1}"#, r#"{"separator":"ab"}"#] {
            assert!(recipe(bad).is_err() && generate(bad, true).is_err(), "{bad}");
        }
        let mine = r#"{"length":10,"symbols":"","words":4,"separator":" "}"#;
        let (word, phrase) = (generate(mine, false).unwrap(), generate(mine, true).unwrap());
        assert!(word.len() == 10 && word.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(phrase.split(' ').count(), 4);
        assert_eq!(generate("", false).unwrap().len(), 20);
    }

    #[test]
    fn apps_are_places_too() {
        let mut o = new();
        let id = o.save(None, r#"{"title":"T","username":"me","password":"p"}"#, 1).unwrap();
        let app = "ios:ABCDE12345.com.example.app";
        assert!(!o.is_for(&id, app).unwrap());
        assert!(o.propose(&id, app).unwrap().unwrap().contains("com.example.app"));
        o.associate(&id, app, 2).unwrap();
        o.associate(&id, "https://login.example.com", 2).unwrap();
        assert!(o.is_for(&id, app).unwrap() && !o.is_for(&id, "ios:ZZZZZ12345.com.example.app").unwrap());
        let known = o.identities().unwrap();
        assert!(
            known.contains(r#""at":"ABCDE12345.com.example.app""#)
                && known.contains(r#""at":"https://login.example.com""#)
        );
    }
}

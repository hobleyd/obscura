//! `obscura-client` as the extension's background page sees it. Structured
//! values cross as JSON; `now` is Unix seconds, as WebAssembly has no clock.

use data_encoding::BASE64;
use obscura_client::{Client, Joining, passkeys::NewPasskey};
use obscura_core::{
    Uuid,
    api::Challenge,
    item::Item,
    matching::{Association, Scope, Target},
    secret::SecretString,
    totp::Totp,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

type Js<T> = Result<T, JsError>;

fn to_json(value: &impl Serialize) -> Js<String> {
    Ok(serde_json::to_string(value)?)
}

fn from_json<T: DeserializeOwned>(text: &str) -> Js<T> {
    // serde's message can quote the text, which may be a secret.
    serde_json::from_str(text).map_err(|_| JsError::new("unexpected data"))
}

fn uuid(text: &str) -> Js<Uuid> {
    Uuid::parse_str(text.trim()).map_err(|_| JsError::new("that is not a valid id"))
}

/// Pages Obscura can't fill, such as about:blank, are nobody's.
fn target(url: &str) -> Option<Target> {
    Target::web(url).ok()
}

fn need(url: &str) -> Js<Target> {
    Ok(Target::web(url)?)
}

/// Items, codes, and which existing item each code seems to belong to.
type Import = (Vec<Item>, Vec<Totp>, Vec<Option<usize>>);

#[wasm_bindgen]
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

#[wasm_bindgen]
impl Obscura {
    pub fn create(server: &str, invite: &str, password: String, device: &str) -> Js<Obscura> {
        let (client, register) = Client::create(server, invite, &SecretString::new(password), device)?;
        Ok(Self { client, register: Some(to_json(&register)?), import: None })
    }

    /// The registration to send, once.
    pub fn register(&mut self) -> Option<String> {
        self.register.take()
    }

    pub fn unlock(profile: &str, password: String) -> Js<Obscura> {
        Ok(Client::unlock(from_json(profile)?, &SecretString::new(password))?.into())
    }

    pub fn resume(profile: &str, session: &str) -> Js<Obscura> {
        let session = BASE64.decode(session.as_bytes()).map_err(|_| JsError::new("unexpected data"))?;
        Ok(Client::resume(from_json(profile)?, &session)?.into())
    }

    pub fn check_password(&self, password: String) -> bool {
        self.client.check_password(&SecretString::new(password))
    }

    pub fn profile(&self) -> Js<String> {
        to_json(self.client.profile())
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

    pub fn sign_in(&self, challenge: &str) -> Js<String> {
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

    pub fn version(&self) -> f64 {
        self.client.version() as f64
    }

    pub fn unsent(&self) -> usize {
        self.client.unsent()
    }

    /// How many conflicts there were.
    pub fn apply(&mut self, contents: &str) -> Js<usize> {
        Ok(self.client.apply(from_json(contents)?)?.conflicts)
    }

    pub fn commit(&mut self) -> Js<Option<String>> {
        self.client.commit()?.map(|c| to_json(&c)).transpose()
    }

    pub fn committed(&mut self) -> Js<()> {
        Ok(self.client.committed()?)
    }

    pub fn list(&self, url: &str, search: &str) -> Js<String> {
        to_json(&self.client.list(target(url).as_ref(), search))
    }

    /// Without its passkeys' private keys, which nothing outside needs.
    pub fn get(&self, id: &str) -> Js<String> {
        let item = self.client.get(uuid(id)?).ok_or_else(|| JsError::new("no such item"))?;
        let mut value = serde_json::to_value(item)?;
        for passkey in value["passkeys"].as_array_mut().into_iter().flatten() {
            passkey.as_object_mut().map(|p| p.remove("private_key"));
        }
        Ok(value.to_string())
    }

    /// An item as `get` gives it, changed. Passkeys can be dropped, not altered.
    pub fn save(&mut self, id: Option<String>, item: &str, now: f64) -> Js<String> {
        let id = id.map(|id| uuid(&id)).transpose()?;
        let mut value: Value = from_json(item)?;
        let kept: Vec<String> = value["passkeys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| Some(p["credential_id"].as_str()?.to_owned()))
            .collect();
        value.as_object_mut().map(|v| v.remove("passkeys"));
        let mut item: Item = serde_json::from_value(value).map_err(|_| JsError::new("unexpected data"))?;
        if let Some(old) = id.and_then(|id| self.client.get(id)) {
            item.passkeys =
                old.passkeys.iter().filter(|p| kept.contains(&p.credential_id)).cloned().collect();
        }
        Ok(self.client.save(id, item, now as u64)?.to_string())
    }

    pub fn delete(&mut self, id: &str) -> Js<()> {
        Ok(self.client.delete(uuid(id)?)?)
    }

    pub fn is_for(&self, id: &str, url: &str) -> Js<bool> {
        let id = uuid(id)?;
        Ok(target(url).is_some_and(|t| self.client.is_for(id, &t)))
    }

    /// The offer to add this page to the item, or None if it's there already.
    pub fn propose(&self, id: &str, url: &str) -> Js<Option<String>> {
        self.client.propose(uuid(id)?, &need(url)?)?.map(|p| to_json(&p)).transpose()
    }

    pub fn associate(&mut self, id: &str, url: &str, now: f64) -> Js<()> {
        Ok(self.client.associate(uuid(id)?, &need(url)?, now as u64)?)
    }

    pub fn codes(&self, id: &str, now: f64) -> Js<String> {
        let item = self.client.get(uuid(id)?).ok_or_else(|| JsError::new("no such item"))?;
        let codes: Vec<Value> = item
            .totp
            .iter()
            .filter_map(|t| {
                Some(json!({ "code": t.code(now as u64).ok()?, "left": t.seconds_left(now as u64), "issuer": t.issuer }))
            })
            .collect();
        to_json(&codes)
    }

    // ---- passkeys ----

    pub fn passkeys(&self, origin: &str, rp_id: &str, allowed: &str) -> Js<String> {
        to_json(&self.client.passkeys(origin, rp_id, &from_json::<Vec<String>>(allowed)?)?)
    }

    pub fn passkey_homes(&self, origin: &str) -> Js<String> {
        to_json(&self.client.passkey_homes(origin)?)
    }

    pub fn create_passkey(
        &mut self,
        origin: &str,
        request: &str,
        into: Option<String>,
        verified: bool,
        now: f64,
    ) -> Js<String> {
        let into = into.map(|id| uuid(&id)).transpose()?;
        to_json(&self.client.create_passkey(
            origin,
            &from_json::<NewPasskey>(request)?,
            into,
            verified,
            now as u64,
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
    ) -> Js<String> {
        to_json(&self.client.use_passkey(origin, rp_id, challenge, uuid(item)?, credential, verified)?)
    }

    // ---- importing ----

    /// Reads an export and says what's in it. Nothing is saved until `import`.
    pub fn preview(&mut self, file: &[u8], password: Option<String>) -> Js<String> {
        use obscura_import::{Error, bitwarden, suggest, twofas};
        let password = password.as_deref().filter(|p| !p.is_empty());
        let (items, codes, notices) = match bitwarden::read(file, password) {
            Ok((items, notices)) => (items, vec![], notices),
            Err(Error::Format(_)) => match twofas::read(file, password) {
                Ok((codes, notices)) => (vec![], codes, notices),
                Err(Error::Format(_)) => return Err(JsError::new("this is not a Bitwarden or 2FAS export")),
                Err(e) => return Err(e.into()),
            },
            Err(e) => return Err(e.into()),
        };
        let existing: Vec<Item> = self.client.all().map(|(_, i)| i.clone()).collect();
        let homes = suggest(&existing, &codes);
        let shown: Vec<Value> = codes
            .iter()
            .zip(&homes)
            .map(|(c, home)| {
                let home = home.map(|i| format!("{} ({})", existing[i].title, existing[i].username));
                json!({ "issuer": c.issuer, "account": c.account, "home": home })
            })
            .collect();
        let notices: Vec<Value> =
            notices.iter().map(|n| json!({ "entry": n.entry, "message": n.message })).collect();
        let passkeys: usize = items.iter().map(|i| i.passkeys.len()).sum();
        let summary =
            json!({ "items": items.len(), "passkeys": passkeys, "codes": shown, "notices": notices });
        self.import = Some((items, codes, homes));
        Ok(summary.to_string())
    }

    /// Saves what `preview` read. `joined` lists the codes to put in the login
    /// suggested for them; the rest become items of their own.
    pub fn import(&mut self, joined: &str, now: f64) -> Js<usize> {
        let joined: Vec<usize> = from_json(joined)?;
        let (mut items, codes, homes) =
            self.import.take().ok_or_else(|| JsError::new("choose a file first"))?;
        let ids: Vec<Uuid> = self.client.all().map(|(id, _)| id).collect();
        let count = items.len() + codes.len();
        for (n, code) in codes.into_iter().enumerate() {
            match homes[n].filter(|_| joined.contains(&n)).and_then(|i| ids.get(i)) {
                Some(&id) => {
                    let mut item = self.client.get(id).ok_or_else(|| JsError::new("no such item"))?.clone();
                    if !item.totp.contains(&code) {
                        item.totp.push(code);
                        self.client.save(Some(id), item, now as u64)?;
                    }
                }
                None => items.push(Item {
                    title: code.issuer.clone(),
                    username: code.account.clone(),
                    totp: vec![code],
                    created: now as u64,
                    modified: now as u64,
                    ..Item::default()
                }),
            }
        }
        self.client.import(items)?;
        Ok(count)
    }
}

/// A new device for an account that exists; see `Client::join`.
#[wasm_bindgen]
pub struct Join(Joining);

#[wasm_bindgen]
impl Join {
    #[wasm_bindgen(constructor)]
    pub fn new(server: &str, record: &str, secret_key: &str, password: String, device: &str) -> Js<Join> {
        Ok(Self(Client::join(server, from_json(record)?, secret_key, &SecretString::new(password), device)?))
    }

    pub fn challenge(&self) -> String {
        json!({ "account": self.0.account(), "device": self.0.device() }).to_string()
    }

    pub fn sign_in(&self, challenge: &str) -> Js<String> {
        to_json(&self.0.sign_in(&from_json::<Challenge>(challenge)?.nonce)?)
    }

    pub fn finish(self, vaults: &str, token: &str) -> Js<Obscura> {
        let vaults: Vec<obscura_core::api::VaultSummary> = from_json(vaults)?;
        let first = vaults.first().ok_or_else(|| JsError::new("this account has no vault"))?;
        Ok(self.0.finish(first, token)?.into())
    }
}

#[wasm_bindgen]
pub fn origin(server: &str) -> Js<String> {
    Ok(obscura_core::api::origin(server)?)
}

#[wasm_bindgen]
pub fn check_id(id: &str) -> Js<String> {
    Ok(uuid(id)?.to_string())
}

#[wasm_bindgen]
pub fn generate(length: usize, symbols: bool) -> String {
    obscura_core::generate::password(length, symbols).expose().to_owned()
}

/// Typed text to the form items hold, or an error to show.
#[wasm_bindgen]
pub fn website(address: &str, exact: bool) -> Js<String> {
    to_json(&Association::website(address, if exact { Scope::Host } else { Scope::Site })?)
}

#[wasm_bindgen]
pub fn totp(text: &str) -> Js<String> {
    to_json(&Totp::parse(text)?)
}

/// Whether a page may use a relying party id; if not, the browser can say why.
#[wasm_bindgen]
pub fn may_use(origin: &str, rp_id: &str) -> bool {
    target(origin).is_some_and(|t| match t {
        Target::Web(url) => obscura_core::passkey::check_rp_id(&url, rp_id).is_ok(),
        _ => false,
    })
}

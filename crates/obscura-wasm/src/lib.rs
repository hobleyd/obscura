//! `obscura_client::facade` as the extension's background page sees it. There
//! is nothing here but translation.

use obscura_client::facade;
use obscura_core::secret::SecretString;
use wasm_bindgen::prelude::*;

type Js<T> = Result<T, JsError>;

#[wasm_bindgen]
pub struct Obscura(facade::Obscura);

#[wasm_bindgen]
impl Obscura {
    pub fn create(server: &str, invite: &str, password: String, breaches: &str, device: &str) -> Js<Obscura> {
        Ok(Self(facade::Obscura::create(server, invite, &SecretString::new(password), breaches, device)?))
    }

    /// The registration to send, once.
    pub fn register(&mut self) -> Option<String> {
        self.0.register()
    }

    pub fn unlock(profile: &str, password: String) -> Js<Obscura> {
        Ok(Self(facade::Obscura::unlock(profile, &SecretString::new(password))?))
    }

    pub fn resume(profile: &str, session: &str) -> Js<Obscura> {
        Ok(Self(facade::Obscura::resume(profile, session)?))
    }

    pub fn check_password(&self, password: String) -> bool {
        self.0.check_password(&SecretString::new(password))
    }

    pub fn profile(&self) -> Js<String> {
        Ok(self.0.profile()?)
    }

    pub fn session(&self) -> String {
        self.0.session()
    }

    pub fn kit(&self) -> String {
        self.0.kit()
    }

    pub fn challenge(&self) -> String {
        self.0.challenge()
    }

    pub fn sign_in(&self, challenge: &str) -> Js<String> {
        Ok(self.0.sign_in(challenge)?)
    }

    pub fn set_token(&mut self, token: &str) {
        self.0.set_token(token);
    }

    pub fn token(&self) -> Option<String> {
        self.0.token()
    }

    pub fn vault(&self) -> String {
        self.0.vault()
    }

    pub fn version(&self) -> f64 {
        self.0.version() as f64
    }

    pub fn unsent(&self) -> usize {
        self.0.unsent()
    }

    pub fn apply(&mut self, contents: &str) -> Js<usize> {
        Ok(self.0.apply(contents)?)
    }

    pub fn commit(&mut self) -> Js<Option<String>> {
        Ok(self.0.commit()?)
    }

    pub fn committed(&mut self) -> Js<()> {
        Ok(self.0.committed()?)
    }

    /// `is_current` for a locked profile.
    pub fn same_record(profile: &str, record: &str) -> Js<bool> {
        Ok(facade::same_record(profile, record)?)
    }

    pub fn is_current(&self, record: &str) -> Js<bool> {
        Ok(self.0.is_current(record)?)
    }

    pub fn plan(&self, current: String, new: String, breaches: &str, new_secret_key: bool) -> Js<String> {
        Ok(self.0.plan(&SecretString::new(current), &SecretString::new(new), breaches, new_secret_key)?)
    }

    pub fn planned_kit(&self, plan: &str) -> Js<String> {
        Ok(self.0.planned_kit(plan)?)
    }

    pub fn rotate(&mut self, plan: &str, challenge: &str) -> Js<String> {
        Ok(self.0.rotate(plan, challenge)?)
    }

    pub fn rotated(&mut self) -> Js<()> {
        Ok(self.0.rotated()?)
    }

    pub fn saw_devices(&mut self, devices: &str) -> Js<bool> {
        Ok(self.0.saw_devices(devices)?)
    }

    pub fn new_devices(&self) -> Js<String> {
        Ok(self.0.new_devices()?)
    }

    pub fn know_device(&mut self, id: &str) -> Js<()> {
        Ok(self.0.know_device(id)?)
    }

    pub fn list(&self, url: &str, search: &str) -> Js<String> {
        Ok(self.0.list(url, search)?)
    }

    pub fn get(&self, id: &str) -> Js<String> {
        Ok(self.0.get(id)?)
    }

    pub fn save(&mut self, id: Option<String>, item: &str, now: f64) -> Js<String> {
        Ok(self.0.save(id.as_deref(), item, now as u64)?)
    }

    pub fn delete(&mut self, ids: &str) -> Js<()> {
        Ok(self.0.delete(ids)?)
    }

    pub fn recipe(&self) -> Js<String> {
        Ok(self.0.recipe()?)
    }

    pub fn set_recipe(&mut self, recipe: &str, now: f64) -> Js<()> {
        Ok(self.0.set_recipe(recipe, now as u64)?)
    }

    pub fn folders(&self) -> Js<String> {
        Ok(self.0.folders()?)
    }

    pub fn file(&mut self, ids: &str, folder: &str, now: f64) -> Js<()> {
        Ok(self.0.file(ids, folder, now as u64)?)
    }

    pub fn rename_folder(&mut self, from: &str, to: &str, now: f64) -> Js<()> {
        Ok(self.0.rename_folder(from, to, now as u64)?)
    }

    pub fn is_for(&self, id: &str, url: &str) -> Js<bool> {
        Ok(self.0.is_for(id, url)?)
    }

    pub fn propose(&self, id: &str, url: &str) -> Js<Option<String>> {
        Ok(self.0.propose(id, url)?)
    }

    pub fn associate(&mut self, id: &str, url: &str, now: f64) -> Js<()> {
        Ok(self.0.associate(id, url, now as u64)?)
    }

    pub fn codes(&self, id: &str, now: f64) -> Js<String> {
        Ok(self.0.codes(id, now as u64)?)
    }

    pub fn passkeys(&self, origin: &str, rp_id: &str, allowed: &str) -> Js<String> {
        Ok(self.0.passkeys(origin, rp_id, allowed)?)
    }

    pub fn passkey_homes(&self, origin: &str) -> Js<String> {
        Ok(self.0.passkey_homes(origin)?)
    }

    pub fn create_passkey(
        &mut self,
        origin: &str,
        request: &str,
        into: Option<String>,
        verified: bool,
        now: f64,
    ) -> Js<String> {
        Ok(self.0.create_passkey(origin, request, into.as_deref(), verified, now as u64)?)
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
        Ok(self.0.use_passkey(origin, rp_id, challenge, item, credential, verified)?)
    }

    pub fn preview(&mut self, file: &[u8], password: Option<String>) -> Js<String> {
        Ok(self.0.preview(file, password.map(SecretString::new).as_ref())?)
    }

    pub fn import(&mut self, homes: &str, now: f64) -> Js<usize> {
        Ok(self.0.import(homes, now as u64)?)
    }
}

/// A new device for an account that exists.
#[wasm_bindgen]
pub struct Join(facade::Join);

#[wasm_bindgen]
impl Join {
    #[wasm_bindgen(constructor)]
    pub fn new(server: &str, record: &str, secret_key: &str, password: String, device: &str) -> Js<Join> {
        Ok(Self(facade::Join::new(server, record, secret_key, &SecretString::new(password), device)?))
    }

    /// For a device that was here before the keys changed.
    pub fn renew(profile: &str, record: &str, secret_key: &str, password: String) -> Js<Join> {
        Ok(Self(facade::Join::renew(profile, record, secret_key, &SecretString::new(password))?))
    }

    pub fn challenge(&self) -> String {
        self.0.challenge()
    }

    pub fn sign_in(&self, challenge: &str) -> Js<String> {
        Ok(self.0.sign_in(challenge)?)
    }

    pub fn finish(self, vaults: &str, token: &str) -> Js<Obscura> {
        Ok(Obscura(self.0.finish(vaults, token)?))
    }
}

#[wasm_bindgen]
pub fn origin(server: &str) -> Js<String> {
    Ok(facade::origin(server)?)
}

#[wasm_bindgen]
pub fn check_id(id: &str) -> Js<String> {
    Ok(facade::check_id(id)?)
}

#[wasm_bindgen]
pub fn breach_query(password: String) -> Js<String> {
    Ok(facade::breach_query(&SecretString::new(password))?)
}

#[wasm_bindgen]
pub fn generate(recipe: &str, phrase: bool) -> Js<String> {
    Ok(facade::generate(recipe, phrase)?)
}

#[wasm_bindgen]
pub fn website(address: &str, exact: bool) -> Js<String> {
    Ok(facade::website(address, exact)?)
}

#[wasm_bindgen]
pub fn totp(text: &str) -> Js<String> {
    Ok(facade::totp(text)?)
}

#[wasm_bindgen]
pub fn may_use(origin: &str, rp_id: &str) -> bool {
    facade::may_use(origin, rp_id)
}

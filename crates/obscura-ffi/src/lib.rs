//! `obscura_client::facade` for Swift and Kotlin. There is nothing here
//! but translation and a lock.

use obscura_client::{
    facade,
    passkeys::{NewPasskey, Registered, Signed},
};
use obscura_core::secret::SecretString;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum Failure {
    #[error("{reason}")]
    Because { reason: String },
}

impl From<facade::Failure> for Failure {
    fn from(e: facade::Failure) -> Self {
        Self::Because { reason: e.to_string() }
    }
}

type Outcome<T> = Result<T, Failure>;

/// What a new device starts from; keep `secret_key` in the keychain.
#[derive(uniffi::Record)]
pub struct Parts {
    pub profile: String,
    pub secret_key: String,
}

#[derive(uniffi::Record)]
pub struct PasskeyRequest {
    pub rp_id: String,
    /// base64url
    pub user_id: String,
    pub user_name: String,
}

#[derive(uniffi::Record)]
pub struct NewCredential {
    /// base64url
    pub credential_id: String,
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// SubjectPublicKeyInfo
    pub public_key: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// base64url
    pub user_handle: String,
}

#[derive(uniffi::Object)]
pub struct Vault(Mutex<facade::Obscura>);

impl Vault {
    fn new(inner: facade::Obscura) -> Arc<Self> {
        Arc::new(Self(Mutex::new(inner)))
    }

    fn lock(&self) -> MutexGuard<'_, facade::Obscura> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl Vault {
    #[uniffi::constructor]
    pub fn create(
        server: &str,
        invite: &str,
        password: String,
        breaches: &str,
        device: &str,
    ) -> Outcome<Arc<Self>> {
        let password = SecretString::new(password);
        Ok(Self::new(facade::Obscura::create(server, invite, &password, breaches, device)?))
    }

    #[uniffi::constructor]
    pub fn unlock(profile: &str, secret_key: &str, password: String) -> Outcome<Arc<Self>> {
        let whole = facade::whole(profile, secret_key)?;
        Ok(Self::new(facade::Obscura::unlock(&whole, &SecretString::new(password))?))
    }

    #[uniffi::constructor]
    pub fn resume(profile: &str, secret_key: &str, session: &str) -> Outcome<Arc<Self>> {
        Ok(Self::new(facade::Obscura::resume(&facade::whole(profile, secret_key)?, session)?))
    }

    /// The registration to send, once.
    pub fn register(&self) -> Option<String> {
        self.lock().register()
    }

    pub fn check_password(&self, password: String) -> bool {
        self.lock().check_password(&SecretString::new(password))
    }

    pub fn parts(&self) -> Outcome<Parts> {
        let (profile, secret_key) = self.lock().parts()?;
        Ok(Parts { profile, secret_key })
    }

    pub fn session(&self) -> String {
        self.lock().session()
    }

    pub fn kit(&self) -> String {
        self.lock().kit()
    }

    pub fn challenge(&self) -> String {
        self.lock().challenge()
    }

    pub fn sign_in(&self, challenge: &str) -> Outcome<String> {
        Ok(self.lock().sign_in(challenge)?)
    }

    pub fn set_token(&self, token: &str) {
        self.lock().set_token(token);
    }

    pub fn token(&self) -> Option<String> {
        self.lock().token()
    }

    pub fn vault(&self) -> String {
        self.lock().vault()
    }

    pub fn version(&self) -> u64 {
        self.lock().version()
    }

    pub fn unsent(&self) -> u64 {
        self.lock().unsent() as u64
    }

    pub fn apply(&self, contents: &str) -> Outcome<u64> {
        Ok(self.lock().apply(contents)? as u64)
    }

    pub fn commit(&self) -> Outcome<Option<String>> {
        Ok(self.lock().commit()?)
    }

    pub fn committed(&self) -> Outcome<()> {
        Ok(self.lock().committed()?)
    }

    pub fn is_current(&self, record: &str) -> Outcome<bool> {
        Ok(self.lock().is_current(record)?)
    }

    pub fn plan(
        &self,
        current: String,
        new: String,
        breaches: &str,
        new_secret_key: bool,
    ) -> Outcome<String> {
        let (current, new) = (SecretString::new(current), SecretString::new(new));
        Ok(self.lock().plan(&current, &new, breaches, new_secret_key)?)
    }

    pub fn planned_kit(&self, plan: &str) -> Outcome<String> {
        Ok(self.lock().planned_kit(plan)?)
    }

    pub fn rotate(&self, plan: &str, challenge: &str) -> Outcome<String> {
        Ok(self.lock().rotate(plan, challenge)?)
    }

    pub fn rotated(&self) -> Outcome<()> {
        Ok(self.lock().rotated()?)
    }

    pub fn saw_devices(&self, devices: &str) -> Outcome<bool> {
        Ok(self.lock().saw_devices(devices)?)
    }

    pub fn new_devices(&self) -> Outcome<String> {
        Ok(self.lock().new_devices()?)
    }

    pub fn know_device(&self, id: &str) -> Outcome<()> {
        Ok(self.lock().know_device(id)?)
    }

    pub fn list(&self, at: &str, search: &str) -> Outcome<String> {
        Ok(self.lock().list(at, search)?)
    }

    pub fn get(&self, id: &str) -> Outcome<String> {
        Ok(self.lock().get(id)?)
    }

    pub fn save(&self, id: Option<String>, item: &str, now: u64) -> Outcome<String> {
        Ok(self.lock().save(id.as_deref(), item, now)?)
    }

    pub fn delete(&self, ids: &str) -> Outcome<()> {
        Ok(self.lock().delete(ids)?)
    }

    pub fn recipe(&self) -> Outcome<String> {
        Ok(self.lock().recipe()?)
    }

    pub fn set_recipe(&self, recipe: &str, now: u64) -> Outcome<()> {
        Ok(self.lock().set_recipe(recipe, now)?)
    }

    pub fn folders(&self) -> Outcome<String> {
        Ok(self.lock().folders()?)
    }

    pub fn file(&self, ids: &str, folder: &str, now: u64) -> Outcome<()> {
        Ok(self.lock().file(ids, folder, now)?)
    }

    pub fn rename_folder(&self, from: &str, to: &str, now: u64) -> Outcome<()> {
        Ok(self.lock().rename_folder(from, to, now)?)
    }

    pub fn is_for(&self, id: &str, at: &str) -> Outcome<bool> {
        Ok(self.lock().is_for(id, at)?)
    }

    pub fn propose(&self, id: &str, at: &str) -> Outcome<Option<String>> {
        Ok(self.lock().propose(id, at)?)
    }

    pub fn associate(&self, id: &str, at: &str, now: u64) -> Outcome<()> {
        Ok(self.lock().associate(id, at, now)?)
    }

    pub fn codes(&self, id: &str, now: u64) -> Outcome<String> {
        Ok(self.lock().codes(id, now)?)
    }

    pub fn identities(&self) -> Outcome<String> {
        Ok(self.lock().identities()?)
    }

    pub fn hints(&self) -> Outcome<String> {
        Ok(self.lock().hints()?)
    }

    pub fn passkeys(&self, rp_id: &str, allowed: Vec<String>) -> Outcome<String> {
        Ok(self.lock().passkeys_for(rp_id, &allowed)?)
    }

    pub fn create_passkey(
        &self,
        request: PasskeyRequest,
        into: Option<String>,
        verified: bool,
        now: u64,
    ) -> Outcome<NewCredential> {
        let request = NewPasskey {
            rp_id: request.rp_id,
            rp_name: String::new(),
            user_id: request.user_id,
            display_name: request.user_name.clone(),
            user_name: request.user_name,
            challenge: String::new(),
        };
        let Registered { credential_id, attestation_object, authenticator_data, public_key } =
            self.lock().register_passkey(&request, into.as_deref(), verified, now)?;
        Ok(NewCredential { credential_id, attestation_object, authenticator_data, public_key })
    }

    /// `hash` is the client data's. The system has checked the site.
    pub fn use_passkey(
        &self,
        rp_id: &str,
        credential: &str,
        hash: Vec<u8>,
        verified: bool,
    ) -> Outcome<Assertion> {
        let Signed { authenticator_data, signature, user_handle, .. } =
            self.lock().sign_passkey(rp_id, credential, &hash, verified)?;
        Ok(Assertion { authenticator_data, signature, user_handle })
    }

    pub fn preview(&self, file: Vec<u8>, password: String) -> Outcome<String> {
        Ok(self.lock().preview(&file, Some(&SecretString::new(password)))?)
    }

    pub fn import(&self, homes: &str, now: u64) -> Outcome<u64> {
        Ok(self.lock().import(homes, now)? as u64)
    }
}

/// A new device for an account that exists.
#[derive(uniffi::Object)]
pub struct Join(Mutex<Option<facade::Join>>);

impl Join {
    fn with<T>(&self, use_it: impl FnOnce(&facade::Join) -> T) -> Outcome<T> {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.as_ref().map(use_it).ok_or_else(over)
    }
}

fn over() -> Failure {
    Failure::Because { reason: "this has already finished".into() }
}

#[uniffi::export]
impl Join {
    #[uniffi::constructor]
    pub fn new(
        server: &str,
        record: &str,
        secret_key: &str,
        password: String,
        device: &str,
    ) -> Outcome<Arc<Self>> {
        let join = facade::Join::new(server, record, secret_key, &SecretString::new(password), device)?;
        Ok(Arc::new(Self(Mutex::new(Some(join)))))
    }

    /// For a device that was here before the keys changed. `new_secret_key` is
    /// empty if there's no new kit.
    #[uniffi::constructor]
    pub fn renew(
        profile: &str,
        secret_key: &str,
        record: &str,
        new_secret_key: &str,
        password: String,
    ) -> Outcome<Arc<Self>> {
        let whole = facade::whole(profile, secret_key)?;
        let join = facade::Join::renew(&whole, record, new_secret_key, &SecretString::new(password))?;
        Ok(Arc::new(Self(Mutex::new(Some(join)))))
    }

    pub fn challenge(&self) -> Outcome<String> {
        self.with(facade::Join::challenge)
    }

    pub fn sign_in(&self, challenge: &str) -> Outcome<String> {
        Ok(self.with(|j| j.sign_in(challenge))??)
    }

    pub fn finish(&self, vaults: &str, token: &str) -> Outcome<Arc<Vault>> {
        let join = self.0.lock().unwrap_or_else(PoisonError::into_inner).take().ok_or_else(over)?;
        Ok(Vault::new(join.finish(vaults, token)?))
    }
}

#[uniffi::export]
pub fn origin(server: &str) -> Outcome<String> {
    Ok(facade::origin(server)?)
}

#[uniffi::export]
pub fn check_id(id: &str) -> Outcome<String> {
    Ok(facade::check_id(id)?)
}

/// `Vault::is_current` for a locked profile.
#[uniffi::export]
pub fn same_record(profile: &str, record: &str) -> Outcome<bool> {
    Ok(facade::same_record(profile, record)?)
}

#[uniffi::export]
pub fn breach_query(password: String) -> Outcome<String> {
    Ok(facade::breach_query(&SecretString::new(password))?)
}

#[uniffi::export]
pub fn recipe(text: &str) -> Outcome<String> {
    Ok(facade::recipe(text)?)
}

#[uniffi::export]
pub fn generate(recipe: &str, phrase: bool) -> Outcome<String> {
    Ok(facade::generate(recipe, phrase)?)
}

#[uniffi::export]
pub fn website(address: &str, exact: bool) -> Outcome<String> {
    Ok(facade::website(address, exact)?)
}

#[uniffi::export]
pub fn totp(text: &str) -> Outcome<String> {
    Ok(facade::totp(text)?)
}

// ---- Android ----

#[uniffi::export]
pub fn hinted(hints: &str, at: &str) -> Outcome<String> {
    Ok(facade::hinted(hints, at)?)
}

#[uniffi::export]
pub fn hinted_passkeys(hints: &str, rp_id: &str, allowed: Vec<String>) -> Outcome<String> {
    Ok(facade::hinted_passkeys(hints, rp_id, &allowed)?)
}

#[uniffi::export]
pub fn may_use(origin: &str, rp_id: &str) -> bool {
    facade::may_use(origin, rp_id)
}

#[uniffi::export]
pub fn site_trusts(links: &str, app: &str) -> bool {
    facade::site_trusts(links, app)
}

#[uniffi::export]
pub fn app_client_data(create: bool, challenge: &str, app: &str) -> Outcome<String> {
    Ok(facade::app_client_data(create, challenge, app)?)
}

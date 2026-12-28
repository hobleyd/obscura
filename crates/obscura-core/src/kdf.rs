//! Master password + secret key -> unlock key and sign-in key.

use crate::{
    Error, Result,
    secret::{Key, SecretString},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Argon2id settings. The server stores and returns them, so they are checked
/// on every use: too weak would help it guess, too strong would hang the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// RFC 9106's second recommended setting, which a phone and WASM can both run.
pub const MINIMUM: KdfParams = KdfParams { memory_kib: 64 * 1024, iterations: 3, parallelism: 4 };

impl Default for KdfParams {
    fn default() -> Self {
        MINIMUM
    }
}

impl KdfParams {
    pub fn check(&self) -> Result<()> {
        let ok = (MINIMUM.memory_kib..=1024 * 1024).contains(&self.memory_kib)
            && (MINIMUM.iterations..=20).contains(&self.iterations)
            && (1..=16).contains(&self.parallelism);
        if ok { Ok(()) } else { Err(Error::KdfPolicy) }
    }
}

pub(crate) struct Derived {
    pub unlock: Key,
    pub sign_in: Key,
}

pub(crate) fn derive(
    password: &SecretString,
    secret_key: &[u8; 16],
    account: Uuid,
    salt: &[u8; 16],
    params: &KdfParams,
) -> Result<Derived> {
    params.check()?;
    // NFKD, so the same password typed on different keyboards gives the same bytes.
    let mut normal = Zeroizing::new(String::with_capacity(password.expose().len() * 4));
    normal.extend(password.expose().nfkd());

    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32))
            .map_err(|_| Error::KdfPolicy)?,
    );
    // Argon2's output, then the secret key: neither is any use without the other.
    let mut ikm = Zeroizing::new([0u8; 48]);
    argon.hash_password_into(normal.as_bytes(), salt, &mut ikm[..32]).map_err(|_| Error::KdfPolicy)?;
    ikm[32..].copy_from_slice(secret_key);

    let hkdf = Hkdf::<Sha256>::new(Some(account.as_bytes()), &*ikm);
    let expand = |info: &[u8]| {
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf.expand(info, &mut *out).expect("32 bytes is a valid HKDF length");
        Key::from_bytes(*out)
    };
    Ok(Derived { unlock: expand(b"obscura/v1/unlock"), sign_in: expand(b"obscura/v1/sign-in") })
}

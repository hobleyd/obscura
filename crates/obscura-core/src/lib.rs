//! Everything Obscura's clients must agree on, and must never delegate to the
//! server. See docs/security.md for the threat model and the formats.

pub mod account;
pub mod api;
pub mod b64;
pub mod envelope;
pub mod generate;
pub mod item;
pub mod kdf;
pub mod matching;
pub mod passkey;
pub mod secret;
pub mod totp;
pub mod vault;

pub use uuid::Uuid;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// Deliberately says nothing more: wrong key, tampering and the wrong
    /// context are indistinguishable to whoever sent the data.
    #[error("could not decrypt: wrong key, or the data was altered")]
    Decrypt,
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u8),
    #[error("key derivation settings are outside the allowed range")]
    KdfPolicy,
    #[error("the secret key is mistyped or incomplete")]
    SecretKey,
    #[error("the server returned an older or conflicting copy of the vault")]
    Rollback,
    #[error("item does not match the vault's manifest")]
    ManifestMismatch,
    #[error("signature is not valid")]
    Signature,
    #[error("this site may not use that passkey")]
    RelyingParty,
    #[error("invalid {0}")]
    Invalid(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

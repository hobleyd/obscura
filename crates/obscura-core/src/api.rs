//! What clients and the server say to each other, under `/api/v1`.
//!
//! | Request | Body | Answer |
//! | --- | --- | --- |
//! | `POST /register` | `Register` | 201 |
//! | `POST /challenge` | `ChallengeRequest` | `Challenge` |
//! | `POST /sign-in` | `SignIn` | `Session` |
//! | `GET /accounts/{id}` | | `AccountRecord`, to unlock a new device |
//! | `PUT /account` * | `ReplaceRecord` | 204, or 409 if a vault has moved on; every session ends |
//! | `GET /devices` * | | `[Device]` |
//! | `DELETE /devices/{id}` * | | 204; signs that device out |
//! | `GET /vaults` * | | `[VaultSummary]` |
//! | `POST /vaults` * | `NewVault` | 201 |
//! | `GET /vaults/{id}?since=n` * | | `VaultContents`, items changed after version n |
//! | `POST /vaults/{id}/commits` * | `CommitRequest` | 204, or 409 if not the next version |
//!
//! \* needs `Authorization: Bearer <token>`. Failures answer `Failure`.

use crate::{Error, Result, account::AccountRecord, b64, vault::Commit};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

/// The form of a server's address that sign-ins are bound to. https only,
/// except to this machine.
pub fn origin(address: &str) -> Result<String> {
    let url = Url::parse(address).map_err(|_| Error::Invalid("server address"))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.host().is_none() || !(url.scheme() == "https" || url.scheme() == "http" && local) {
        return Err(Error::Invalid("server address"));
    }
    Ok(url.origin().ascii_serialization())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Register {
    pub invite: String,
    pub record: AccountRecord,
    pub vault: NewVault,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewVault {
    pub id: Uuid,
    #[serde(with = "b64")]
    pub wrapped_key: Vec<u8>,
    pub first: CommitRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitRequest {
    pub version: u64,
    #[serde(with = "b64")]
    pub manifest: Vec<u8>,
    pub items: Vec<SealedItem>,
    pub deleted: Vec<Uuid>,
}

impl From<&Commit> for CommitRequest {
    fn from(c: &Commit) -> Self {
        Self {
            version: c.version,
            manifest: c.manifest.clone(),
            items: c
                .items
                .iter()
                .map(|(id, sealed)| SealedItem { id: *id, sealed: sealed.clone() })
                .collect(),
            deleted: c.deleted.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedItem {
    pub id: Uuid,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub account: Uuid,
    pub device: Uuid,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignIn {
    pub account: Uuid,
    pub device: Uuid,
    pub device_name: String,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub expires: u64,
}

/// A vault under a new key. `commit` holds every item it has.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Moved {
    pub id: Uuid,
    #[serde(with = "b64")]
    pub wrapped_key: Vec<u8>,
    pub commit: CommitRequest,
}

impl Moved {
    /// What `Account::authorise` signs. The manifests speak for the items.
    pub fn digest(all: &[Self]) -> [u8; 32] {
        let mut hash = Sha256::new();
        for vault in all {
            hash.update(vault.id);
            for part in [&vault.wrapped_key, &vault.commit.manifest] {
                hash.update((part.len() as u64).to_be_bytes());
                hash.update(part);
            }
        }
        hash.finalize().into()
    }
}

/// New keys for everything. The server does all of it or none.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplaceRecord {
    pub record: AccountRecord,
    /// Every vault the account has.
    pub vaults: Vec<Moved>,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    pub signed_in: u64,
    pub last_seen: u64,
    pub current: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultSummary {
    pub id: Uuid,
    #[serde(with = "b64")]
    pub wrapped_key: Vec<u8>,
    pub version: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultContents {
    pub version: u64,
    #[serde(with = "b64")]
    pub manifest: Vec<u8>,
    pub items: Vec<SealedItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Failure {
    pub error: String,
}

#[cfg(test)]
mod tests {
    #[test]
    fn origins() {
        let ok = |a: &str| super::origin(a).ok();
        assert_eq!(ok("https://Vault.example:443/x?y"), Some("https://vault.example".into()));
        assert_eq!(ok("https://vault.example:8443"), Some("https://vault.example:8443".into()));
        assert_eq!(ok("http://localhost:8080/"), Some("http://localhost:8080".into()));
        assert_eq!((ok("http://vault.example"), ok("vault.example"), ok("file:///x")), (None, None, None));
    }
}

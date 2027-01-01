//! What a vault holds, once decrypted.

use crate::{generate::Recipe, matching::Association, passkey::Passkey, secret::SecretString, totp::Totp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A login: one username and password for any number of sites and apps.
/// A record with neither (just TOTP codes or a note) is fine too.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "SecretString::is_empty")]
    pub password: SecretString,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub associations: Vec<Association>,
    /// Where the person keeps it: "Work", "Shopping". Empty for nowhere. A folder
    /// exists as long as something is in it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub folder: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub totp: Vec<Totp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<Passkey>,
    #[serde(default, skip_serializing_if = "SecretString::is_empty")]
    pub notes: SecretString,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<OldPassword>,
    /// Only in the one record that holds them, which no list shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    /// Unix seconds.
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub modified: u64,
    /// Fields from a newer Obscura, kept so an older client doesn't drop them.
    #[serde(flatten)]
    pub unknown: Map<String, Value>,
}

/// What the person chose for all their devices.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub recipe: Recipe,
    /// From a newer Obscura, as in `Item`.
    #[serde(flatten)]
    pub unknown: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub value: SecretString,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OldPassword {
    pub password: SecretString,
    pub replaced: u64,
}

const HISTORY: usize = 10;

impl Item {
    /// Changes the password, keeping the one it replaces.
    pub fn set_password(&mut self, new: SecretString, now: u64) {
        if self.password == new {
            return;
        }
        let old = std::mem::replace(&mut self.password, new);
        if !old.is_empty() {
            self.password_history.insert(0, OldPassword { password: old, replaced: now });
            self.password_history.truncate(HISTORY);
        }
        self.modified = now;
    }
}

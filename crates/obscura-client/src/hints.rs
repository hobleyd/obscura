//! What a locked vault still knows, for systems that ask for suggestions before
//! anyone has unlocked it (Android). iOS keeps such a list itself.

use crate::{Client, passkeys::Choice};
use obscura_core::{
    Uuid,
    matching::{Association, Match, Target},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hint {
    id: Uuid,
    title: String,
    username: String,
    password: bool,
    totp: bool,
    places: Vec<Association>,
    passkeys: Vec<Key>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Key {
    rp_id: String,
    credential_id: String,
    user_name: String,
}

#[derive(Debug, Serialize)]
pub struct Login<'a> {
    id: Uuid,
    title: &'a str,
    username: &'a str,
    password: bool,
    totp: bool,
}

impl Client {
    pub fn hints(&self) -> Vec<Hint> {
        self.all()
            .map(|(id, i)| Hint {
                id,
                title: i.title.clone(),
                username: i.username.clone(),
                password: !i.password.is_empty(),
                totp: !i.totp.is_empty(),
                places: i.associations.clone(),
                passkeys: i
                    .passkeys
                    .iter()
                    .map(|p| Key {
                        rp_id: p.rp_id.clone(),
                        credential_id: p.credential_id.clone(),
                        user_name: p.user_name.clone(),
                    })
                    .collect(),
            })
            .collect()
    }
}

/// Only certain matches: anything less needs the vault, and a person's say.
pub fn logins<'a>(hints: &'a [Hint], target: &Target) -> Vec<Login<'a>> {
    hints
        .iter()
        .filter(|h| h.places.iter().any(|p| p.matches(target) == Match::Yes))
        .map(|h| Login {
            id: h.id,
            title: &h.title,
            username: &h.username,
            password: h.password,
            totp: h.totp,
        })
        .collect()
}

pub fn passkeys(hints: &[Hint], rp_id: &str, allowed: &[String]) -> Vec<Choice> {
    hints
        .iter()
        .flat_map(|h| h.passkeys.iter().map(move |k| (h, k)))
        .filter(|(_, k)| k.rp_id == rp_id && (allowed.is_empty() || allowed.contains(&k.credential_id)))
        .map(|(h, k)| Choice {
            item: h.id,
            title: h.title.clone(),
            credential_id: k.credential_id.clone(),
            user_name: k.user_name.clone(),
        })
        .collect()
}

//! Passkeys for a browser: what `navigator.credentials` would have done.
//!
//! `origin` must come from the browser, never from the page. On systems that
//! check the site themselves (iOS), the methods without an `origin` do.

use crate::Client;
use data_encoding::BASE64URL_NOPAD;
use obscura_core::{
    Error, Result, Uuid,
    item::Item,
    matching::{Association, Scope, Target},
    passkey::{Passkey, check_rp_id},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

#[derive(Clone, Debug, Serialize)]
pub struct Choice {
    pub item: Uuid,
    pub title: String,
    pub credential_id: String,
    pub user_name: String,
}

/// Raw bytes, for systems that make the client data themselves.
#[derive(Clone, Debug)]
pub struct Registered {
    pub credential_id: String,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Signed {
    pub credential_id: String,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// base64url
    pub user_handle: String,
}

/// The parts of a creation request that matter here. Bytes are base64url.
#[derive(Clone, Debug, Deserialize)]
pub struct NewPasskey {
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    pub display_name: String,
    pub challenge: String,
}

/// Bytes are base64url.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Created {
    pub credential_id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub attestation_object: String,
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Used {
    pub credential_id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
}

/// In the order the specification gives, which some sites rely on.
#[derive(Serialize)]
struct ClientData<'a> {
    r#type: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

fn client_data(kind: &str, challenge: &str, origin: &Url) -> Result<Vec<u8>> {
    let bytes = decode(challenge)?;
    let data = ClientData {
        r#type: kind,
        challenge: &encode(&bytes),
        origin: &origin.origin().ascii_serialization(),
        cross_origin: false,
    };
    serde_json::to_vec(&data).map_err(|_| Error::Invalid("challenge"))
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub(crate) fn decode(text: &str) -> Result<Vec<u8>> {
    BASE64URL_NOPAD.decode(text.as_bytes()).map_err(|_| Error::Invalid("passkey request"))
}

const REPLACED_KEPT: usize = 3;

pub(crate) fn titled(title: &str, replaced: bool) -> String {
    if replaced { format!("{title} (older passkey)") } else { title.into() }
}

fn page(origin: &str, rp_id: &str) -> Result<Url> {
    let url = Url::parse(origin).map_err(|_| Error::RelyingParty)?;
    check_rp_id(&url, rp_id)?;
    Ok(url)
}

impl Client {
    /// The passkeys that could answer. `allowed` limits them to those the site
    /// named; empty means any.
    pub fn passkeys(&self, origin: &str, rp_id: &str, allowed: &[String]) -> Result<Vec<Choice>> {
        page(origin, rp_id)?;
        Ok(self.passkeys_for(rp_id, allowed))
    }

    pub fn passkeys_for(&self, rp_id: &str, allowed: &[String]) -> Vec<Choice> {
        let mut found = Vec::new();
        for (id, item) in self.all() {
            for p in &item.passkeys {
                if p.rp_id == rp_id && (allowed.is_empty() || allowed.contains(&p.credential_id)) {
                    let choice = Choice {
                        item: id,
                        title: titled(&item.title, p.replaced.is_some()),
                        credential_id: p.credential_id.clone(),
                        user_name: p.user_name.clone(),
                    };
                    found.push((p.replaced.is_some(), choice));
                }
            }
        }
        found.sort_by_cached_key(|(replaced, c)| (*replaced, crate::by_name(&c.title, &c.user_name)));
        found.into_iter().map(|(_, choice)| choice).collect()
    }

    /// Makes a passkey and saves it, in `into` or a new item.
    pub fn create_passkey(
        &mut self,
        origin: &str,
        request: &NewPasskey,
        into: Option<Uuid>,
        verified: bool,
        now: u64,
    ) -> Result<Created> {
        let url = page(origin, &request.rp_id)?;
        let client_data = client_data("webauthn.create", &request.challenge, &url)?;
        let made = self.register_passkey(request, into, verified, now)?;
        Ok(Created {
            credential_id: made.credential_id,
            client_data_json: encode(&client_data),
            authenticator_data: encode(&made.authenticator_data),
            attestation_object: encode(&made.attestation_object),
            public_key: encode(&made.public_key),
        })
    }

    /// `create_passkey` without the client data; the challenge isn't used.
    pub fn register_passkey(
        &mut self,
        request: &NewPasskey,
        into: Option<Uuid>,
        verified: bool,
        now: u64,
    ) -> Result<Registered> {
        let user = decode(&request.user_id)?;
        let made =
            Passkey::create(&request.rp_id, &user, &request.user_name, &request.display_name, verified, now)?;
        let mut item = match into {
            Some(id) => self.get(id).ok_or(Error::Invalid("item"))?.clone(),
            None => Item {
                title: if request.rp_name.is_empty() { &request.rp_id } else { &request.rp_name }.clone(),
                username: request.user_name.clone(),
                associations: vec![Association::website(&request.rp_id, Scope::Site)?],
                ..Item::default()
            },
        };
        // A site replaces a person's passkey by making another for the same user.
        // It may yet fail to save it, so the last few stay, behind the new one.
        let same = |p: &Passkey| p.rp_id == made.passkey.rp_id && p.user_handle == made.passkey.user_handle;
        for p in item.passkeys.iter_mut().filter(|p| same(p)) {
            p.replaced.get_or_insert(now);
        }
        while item.passkeys.iter().filter(|p| same(p)).count() > REPLACED_KEPT {
            let oldest = item.passkeys.iter().position(same).expect("there is more than one");
            item.passkeys.remove(oldest);
        }
        let id = made.passkey.credential_id.clone();
        item.passkeys.push(made.passkey);
        self.save(into, item, now)?;
        Ok(Registered {
            credential_id: id,
            authenticator_data: made.authenticator_data,
            attestation_object: made.attestation_object,
            public_key: made.public_key_der,
        })
    }

    pub fn use_passkey(
        &self,
        origin: &str,
        rp_id: &str,
        challenge: &str,
        item: Uuid,
        credential_id: &str,
        verified: bool,
    ) -> Result<Used> {
        let url = page(origin, rp_id)?;
        let client_data = client_data("webauthn.get", challenge, &url)?;
        let signed =
            self.sign_passkey(rp_id, Some(item), credential_id, &Sha256::digest(&client_data), verified)?;
        Ok(Used {
            credential_id: signed.credential_id,
            client_data_json: encode(&client_data),
            authenticator_data: encode(&signed.authenticator_data),
            signature: encode(&signed.signature),
            user_handle: signed.user_handle,
        })
    }

    /// `use_passkey` given the client data's hash. `item` is for when several
    /// items hold the same credential.
    pub fn sign_passkey(
        &self,
        rp_id: &str,
        item: Option<Uuid>,
        credential_id: &str,
        hash: &[u8],
        verified: bool,
    ) -> Result<Signed> {
        let hash = hash.try_into().map_err(|_| Error::Invalid("passkey request"))?;
        let passkey = self
            .all()
            .filter(|(id, _)| item.is_none_or(|wanted| wanted == *id))
            .flat_map(|(_, i)| &i.passkeys)
            .find(|p| p.credential_id == credential_id && p.rp_id == rp_id)
            .ok_or(Error::RelyingParty)?;
        let signed = passkey.sign(hash, verified)?;
        Ok(Signed {
            credential_id: passkey.credential_id.clone(),
            authenticator_data: signed.authenticator_data,
            signature: signed.signature,
            user_handle: passkey.user_handle.clone(),
        })
    }

    /// Items a new passkey for this page could join: the ones already for it.
    pub fn passkey_homes(&self, origin: &str) -> Result<Vec<crate::Row>> {
        let target = Target::web(origin)?;
        Ok(self.list(Some(&target), "").into_iter().filter(|r| r.matches == 2).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_site_a_passkey_is_for_can_use_it() {
        let (mut c, _) = crate::tests::created("https://v.example", "lantern gravel mosaic otter");
        let request = NewPasskey {
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            user_id: encode(b"user"),
            user_name: "me".into(),
            display_name: "Me".into(),
            challenge: encode(b"challenge"),
        };
        let at = "https://login.example.com/path?q";
        let made = c.create_passkey(at, &request, None, false, 1).unwrap();
        let data = String::from_utf8(decode(&made.client_data_json).unwrap()).unwrap();
        assert_eq!(
            data,
            r#"{"type":"webauthn.create","challenge":"Y2hhbGxlbmdl","origin":"https://login.example.com","crossOrigin":false}"#
        );
        let found = c.passkeys(at, "example.com", &[]).unwrap();
        assert_eq!((found.len(), found[0].title.as_str()), (1, "Example"));
        assert!(c.passkeys(at, "example.com", &["other".into()]).unwrap().is_empty());
        let (item, id) = (found[0].item, &found[0].credential_id);
        assert!(c.use_passkey(at, "example.com", "YQ", item, id, true).is_ok());
        for (origin, rp) in [
            ("https://evil.net", "example.com"),
            ("https://evil.net", "evil.net"),
            ("http://example.com", "example.com"),
            ("https://example.com.evil.net", "example.com"),
        ] {
            assert!(c.use_passkey(origin, rp, "YQ", item, id, true).is_err(), "{origin}");
        }
        assert!(c.passkeys("https://evil.net", "example.com", &[]).is_err());

        // Made again for the same user, it goes before the first, which still works.
        assert_eq!(c.passkey_homes(at).unwrap().len(), 1);
        let second = c.create_passkey(at, &request, Some(item), false, 2).unwrap();
        let found = c.passkeys(at, "example.com", &[]).unwrap();
        assert_eq!((found.len(), &found[0].credential_id), (2, &second.credential_id));
        assert_eq!((found[1].title.as_str(), &found[1].credential_id), ("Example (older passkey)", id));
        assert!(c.use_passkey(at, "example.com", "YQ", item, id, true).is_ok());
        for n in 3..9 {
            c.create_passkey(at, &request, Some(item), false, n).unwrap();
        }
        assert_eq!(c.passkeys(at, "example.com", &[]).unwrap().len(), 1 + REPLACED_KEPT);
    }
}

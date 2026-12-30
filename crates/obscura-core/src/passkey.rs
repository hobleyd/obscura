//! Passkeys: a software WebAuthn authenticator (ES256).
//!
//! The private key lives inside the encrypted item, so a passkey syncs like a
//! password does. The person must agree to every `create` and `sign`; `verified`
//! says whether they also proved who they are (biometrics or the master
//! password), and the site is told exactly that.

use crate::{
    Error, Result,
    secret::{SecretString, random},
};
use data_encoding::BASE64URL_NOPAD;
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::DecodePrivateKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

/// Obscura's authenticator id, chosen at random. Identifies the software, not the person.
pub const AAGUID: [u8; 16] =
    [0x38, 0x81, 0x68, 0x1c, 0x6a, 0xe9, 0x4f, 0x16, 0xbb, 0xc0, 0xc6, 0xe2, 0x07, 0xe2, 0x8f, 0x0f];

/// User present, may be backed up, is backed up.
const FLAGS: u8 = 0x01 | 0x08 | 0x10;
const VERIFIED: u8 = 0x04;
const ATTESTED: u8 = 0x40;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    /// base64url
    pub credential_id: String,
    pub rp_id: String,
    /// base64url
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub display_name: String,
    /// The P-256 private scalar, base64url.
    private_key: SecretString,
    #[serde(default)]
    pub created: u64,
    /// When a newer one was made for the same user. Kept, because the site may
    /// never have saved the newer one, and nothing would tell us.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<u64>,
}

pub struct Registration {
    pub passkey: Passkey,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    /// SubjectPublicKeyInfo, for `getPublicKey()`.
    pub public_key_der: Vec<u8>,
}

pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    /// DER, as WebAuthn wants it.
    pub signature: Vec<u8>,
}

/// Whether a page may use a relying party id: https (or localhost), and the id
/// is the page's host or a parent of it that someone can actually register.
/// Browser extensions must call this, since they stand in for the browser's check.
pub fn check_rp_id(origin: &Url, rp_id: &str) -> Result<()> {
    let host = origin.host_str().unwrap_or_default();
    let secure = origin.scheme() == "https" || origin.scheme() == "http" && host == "localhost";
    let is_domain = matches!(origin.host(), Some(url::Host::Domain(_)));
    let covers = host == rp_id
        || host.strip_suffix(rp_id).is_some_and(|rest| rest.ends_with('.'))
            && psl::domain_str(rp_id).is_some();
    if secure && is_domain && !rp_id.is_empty() && covers { Ok(()) } else { Err(Error::RelyingParty) }
}

impl Passkey {
    pub fn create(
        rp_id: &str,
        user_handle: &[u8],
        user_name: &str,
        display_name: &str,
        verified: bool,
        now: u64,
    ) -> Result<Registration> {
        if user_handle.is_empty() || user_handle.len() > 64 {
            return Err(Error::Invalid("passkey user"));
        }
        let key = loop {
            // Fails only for zero or beyond the curve's order: about 1 in 2^32.
            let bytes = Zeroizing::new(random::<32>());
            if let Ok(key) = SigningKey::from_slice(&*bytes) {
                break key;
            }
        };
        let id: [u8; 32] = random();
        let passkey = Self {
            credential_id: BASE64URL_NOPAD.encode(&id),
            rp_id: rp_id.into(),
            user_handle: BASE64URL_NOPAD.encode(user_handle),
            user_name: user_name.into(),
            display_name: display_name.into(),
            private_key: encode_key(&key),
            created: now,
            replaced: None,
        };

        let point = key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes(); // 04 | x | y
        let mut data = authenticator_data(rp_id, ATTESTED, verified);
        data.extend(AAGUID);
        data.extend((id.len() as u16).to_be_bytes());
        data.extend(id);
        // COSE key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        data.extend(&point[1..33]);
        data.extend([0x22, 0x58, 0x20]);
        data.extend(&point[33..65]);

        // {"fmt": "none", "attStmt": {}, "authData": bytes}
        let mut object = vec![0xa3];
        object.extend(b"\x63fmt\x64none\x67attStmt\xa0\x68authData\x58");
        object.push(u8::try_from(data.len()).expect("authenticator data is 196 bytes"));
        object.extend(&data);

        // The fixed SubjectPublicKeyInfo header for an uncompressed P-256 key.
        let mut der = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        der.extend(point);
        Ok(Registration {
            passkey,
            authenticator_data: data,
            attestation_object: object,
            public_key_der: der,
        })
    }

    /// One exported by another password manager.
    pub fn import(credential_id: &[u8], rp_id: &str, user_handle: &[u8], pkcs8: &[u8]) -> Result<Self> {
        let key = SigningKey::from_pkcs8_der(pkcs8).map_err(|_| Error::Invalid("passkey"))?;
        Ok(Self {
            credential_id: BASE64URL_NOPAD.encode(credential_id),
            rp_id: rp_id.into(),
            user_handle: BASE64URL_NOPAD.encode(user_handle),
            user_name: String::new(),
            display_name: String::new(),
            private_key: encode_key(&key),
            created: 0,
            replaced: None,
        })
    }

    /// Signs in. The caller has already checked the page with `check_rp_id`.
    pub fn sign(&self, client_data_hash: &[u8; 32], verified: bool) -> Result<Assertion> {
        let bytes = Zeroizing::new(
            BASE64URL_NOPAD
                .decode(self.private_key.expose().as_bytes())
                .map_err(|_| Error::Invalid("passkey"))?,
        );
        let key = SigningKey::from_slice(&bytes).map_err(|_| Error::Invalid("passkey"))?;
        let data = authenticator_data(&self.rp_id, 0, verified);
        let mut message = data.clone();
        message.extend(client_data_hash);
        let signature: Signature = key.sign(&message);
        Ok(Assertion { authenticator_data: data, signature: signature.to_der().as_bytes().to_vec() })
    }
}

fn encode_key(key: &SigningKey) -> SecretString {
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&key.to_bytes());
    SecretString::new(BASE64URL_NOPAD.encode(&*bytes))
}

/// The counter stays 0, as for any synced passkey: copies can't share a count.
fn authenticator_data(rp_id: &str, extra: u8, verified: bool) -> Vec<u8> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(FLAGS | extra | if verified { VERIFIED } else { 0 });
    data.extend([0; 4]);
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;
    use p256::{
        ecdsa::{VerifyingKey, signature::Verifier},
        pkcs8::{DecodePublicKey, EncodePrivateKey},
    };

    #[test]
    fn a_relying_party_can_verify_it() {
        let r = Passkey::create("example.com", b"user", "me", "Me", true, 1).unwrap();
        // The attestation object as an independent CBOR parser reads it.
        let Value::Map(object) = ciborium::from_reader(&r.attestation_object[..]).unwrap() else { panic!() };
        let auth =
            object.iter().find(|(k, _)| k.as_text() == Some("authData")).unwrap().1.as_bytes().unwrap();
        assert_eq!(*auth, r.authenticator_data);
        assert_eq!(auth[..32], Sha256::digest(b"example.com")[..]);
        assert_eq!(auth[32], 0x5d);
        assert_eq!(BASE64URL_NOPAD.encode(&auth[55..87]), r.passkey.credential_id);
        let Value::Map(cose) = ciborium::from_reader(&auth[87..]).unwrap() else { panic!() };
        let get = |n: i64| &cose.iter().find(|(k, _)| *k == Value::from(n)).unwrap().1;
        assert_eq!((get(1), get(3), get(-1)), (&Value::from(2), &Value::from(-7), &Value::from(1)));
        let mut point = vec![4];
        point.extend(get(-2).as_bytes().unwrap());
        point.extend(get(-3).as_bytes().unwrap());
        let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
        assert_eq!(key, VerifyingKey::from_public_key_der(&r.public_key_der).unwrap());

        // Signing in, after a trip through storage.
        let stored: Passkey = serde_json::from_str(&serde_json::to_string(&r.passkey).unwrap()).unwrap();
        let a = stored.sign(&[9; 32], true).unwrap();
        assert_eq!(stored.sign(&[9; 32], false).unwrap().authenticator_data[32], 0x19);
        let mut message = a.authenticator_data.clone();
        message.extend([9; 32]);
        assert_eq!(a.authenticator_data[32], 0x1d);
        key.verify(&message, &Signature::from_der(&a.signature).unwrap()).unwrap();
        assert!(!format!("{stored:?}").contains(stored.private_key.expose()));
    }

    #[test]
    fn imports_pkcs8() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let der = p256::SecretKey::from(&key).to_pkcs8_der().unwrap();
        let p = Passkey::import(b"id", "example.com", b"u", der.as_bytes()).unwrap();
        assert_eq!(p.private_key, encode_key(&key));
        assert!(Passkey::import(b"id", "example.com", b"u", b"junk").is_err());
    }

    #[test]
    fn relying_party_rules() {
        let ok = |origin: &str, rp: &str| check_rp_id(&Url::parse(origin).unwrap(), rp).is_ok();
        assert!(ok("https://example.com", "example.com"));
        assert!(ok("https://login.example.com:8443", "example.com"));
        assert!(ok("http://localhost:3000", "localhost"));
        assert!(!ok("http://example.com", "example.com"));
        assert!(!ok("https://example.com", "login.example.com"));
        assert!(!ok("https://notexample.com", "example.com"));
        assert!(!ok("https://example.com.evil.net", "example.com"));
        assert!(!ok("https://example.com", "com"));
        assert!(!ok("https://a.com.au", "com.au"));
        assert!(!ok("https://me.github.io", "github.io"));
        assert!(!ok("https://192.168.1.1", "192.168.1.1"));
        assert!(!ok("https://example.com", ""));
    }
}

//! Accounts: the secret key, unlocking, changing the password and signing in.

use crate::{
    Error, Result, envelope,
    kdf::{self, KdfParams},
    secret::{Key, SecretString, random},
};
use data_encoding::{Encoding, Specification};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, sync::LazyLock};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 128 random bits made on the first device and never sent to the server.
/// Without it, a stolen database cannot be used to guess the password.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 16]);

/// Crockford's base32: no I, L, O or U, and it reads the first three as 1, 1, 0.
static CROCKFORD: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    spec.translate.from.push_str("abcdefghjkmnpqrstvwxyzILOilo");
    spec.translate.to.push_str("ABCDEFGHJKMNPQRSTVWXYZ110110");
    spec.ignore.push_str("- ");
    spec.encoding().expect("the alphabet is valid")
});

impl SecretKey {
    pub fn generate() -> Self {
        Self(random())
    }

    fn checksum(&self) -> [u8; 4] {
        let hash = Sha256::new().chain_update(b"obscura/v1/secret-key").chain_update(self.0).finalize();
        [hash[0], hash[1], hash[2], hash[3]]
    }

    /// As printed in the emergency kit: OB1- and eight groups of four, the end
    /// of which is a checksum that catches typing mistakes.
    pub fn to_text(&self) -> SecretString {
        let mut bytes = Zeroizing::new([0u8; 20]);
        bytes[..16].copy_from_slice(&self.0);
        bytes[16..].copy_from_slice(&self.checksum());
        let text = Zeroizing::new(CROCKFORD.encode(&*bytes));
        let mut out = String::with_capacity(48);
        out.push_str("OB1");
        for (i, c) in text.chars().enumerate() {
            if i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        SecretString::new(out)
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let text = text.trim();
        let body = match text.get(..3) {
            // "OB1", or how someone might read it aloud.
            Some(p) if p.eq_ignore_ascii_case("OB1") => &text[3..],
            _ => return Err(Error::SecretKey),
        };
        let bytes = Zeroizing::new(CROCKFORD.decode(body.as_bytes()).map_err(|_| Error::SecretKey)?);
        if bytes.len() != 20 {
            return Err(Error::SecretKey);
        }
        let key = Self(bytes[..16].try_into().expect("16 bytes"));
        if key.checksum() == bytes[16..] { Ok(key) } else { Err(Error::SecretKey) }
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// What the server keeps for an account. Nothing here is secret, and nothing
/// here is trusted: changing any of it makes unlocking fail, but for
/// `sign_in_key`, which only the server itself uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRecord {
    pub account: Uuid,
    pub kdf: KdfParams,
    #[serde(with = "crate::b64")]
    pub salt: Vec<u8>,
    #[serde(with = "crate::b64")]
    pub wrapped_key: Vec<u8>,
    /// Ed25519 key that checks sign-ins. The server can verify, not impersonate.
    #[serde(with = "crate::b64")]
    pub sign_in_key: Vec<u8>,
}

impl AccountRecord {
    /// What `Account::authorise` signs: every field, each at a fixed or stated length.
    fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        let context = self.wrap_context();
        for part in context.iter().chain([&self.wrapped_key, &self.sign_in_key]) {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        hash.finalize().into()
    }

    /// The server's check before storing one: that it is usable, not that it is genuine.
    pub fn check(&self) -> Result<()> {
        self.kdf.check()?;
        let key = <&[u8; 32]>::try_from(&self.sign_in_key[..]).map_err(|_| Error::Invalid("sign-in key"))?;
        VerifyingKey::from_bytes(key).map_err(|_| Error::Invalid("sign-in key"))?;
        if self.salt.len() != 16 || self.wrapped_key.len() > 1024 {
            return Err(Error::Invalid("account"));
        }
        Ok(())
    }

    fn wrap_context(&self) -> [Vec<u8>; 3] {
        let kdf = [self.kdf.memory_kib, self.kdf.iterations, self.kdf.parallelism]
            .iter()
            .flat_map(|n| n.to_be_bytes())
            .collect();
        [self.account.as_bytes().to_vec(), kdf, self.salt.clone()]
    }
}

/// An unlocked account.
#[derive(Debug)]
pub struct Account {
    pub id: Uuid,
    key: Key,
    sign_in: Key,
}

const WRAP: &str = "account-key";
const VAULT: &str = "vault-key";
const SIGN_IN: &[u8] = b"obscura/v1/sign-in\0";
const REPLACE: &[u8] = b"obscura/v1/replace-record\0";

impl Account {
    pub fn create(password: &SecretString, secret: &SecretKey) -> Result<(Self, AccountRecord)> {
        Self::protect(Uuid::new_v4(), Key::generate(), password, secret, KdfParams::default())
    }

    fn protect(
        id: Uuid,
        key: Key,
        password: &SecretString,
        secret: &SecretKey,
        kdf: KdfParams,
    ) -> Result<(Self, AccountRecord)> {
        let salt: [u8; 16] = random();
        let derived = kdf::derive(password, &secret.0, id, &salt, &kdf)?;
        let mut record = AccountRecord {
            account: id,
            kdf,
            salt: salt.to_vec(),
            wrapped_key: Vec::new(),
            sign_in_key: SigningKey::from_bytes(derived.sign_in.as_bytes())
                .verifying_key()
                .to_bytes()
                .to_vec(),
        };
        let context = record.wrap_context();
        record.wrapped_key =
            envelope::seal(&derived.unlock, WRAP, &context.each_ref().map(|p| &p[..]), key.as_bytes());
        Ok((Self { id, key, sign_in: derived.sign_in }, record))
    }

    pub fn unlock(record: &AccountRecord, password: &SecretString, secret: &SecretKey) -> Result<Self> {
        let salt = record.salt[..].try_into().map_err(|_| Error::Invalid("salt"))?;
        let derived = kdf::derive(password, &secret.0, record.account, &salt, &record.kdf)?;
        let context = record.wrap_context();
        let key =
            envelope::open(&derived.unlock, WRAP, &context.each_ref().map(|p| &p[..]), &record.wrapped_key)?;
        Ok(Self { id: record.account, key: Key::from_slice(&key)?, sign_in: derived.sign_in })
    }

    /// The same account with every key new, even if the password and secret key
    /// aren't: what the old ones opened, these don't, and the other way round.
    /// Its vaults must be given new keys too (`Vault::move_to`).
    pub fn renew(&self, password: &SecretString, secret: &SecretKey) -> Result<(Self, AccountRecord)> {
        Self::protect(self.id, Key::generate(), password, secret, KdfParams::default())
    }

    /// The unlocked keys, for a client to hold in memory only (a browser
    /// extension's background page is unloaded and reloaded while unlocked).
    pub fn to_session(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([&self.key.as_bytes()[..], self.sign_in.as_bytes()].concat())
    }

    pub fn from_session(id: Uuid, session: &[u8]) -> Result<Self> {
        let (key, sign_in) = session.split_at_checked(32).ok_or(Error::Invalid("session"))?;
        Ok(Self { id, key: Key::from_slice(key)?, sign_in: Key::from_slice(sign_in)? })
    }

    pub fn wrap_vault_key(&self, vault: Uuid, key: &Key) -> Vec<u8> {
        envelope::seal(&self.key, VAULT, &[self.id.as_bytes(), vault.as_bytes()], key.as_bytes())
    }

    pub fn unwrap_vault_key(&self, vault: Uuid, wrapped: &[u8]) -> Result<Key> {
        let key = envelope::open(&self.key, VAULT, &[self.id.as_bytes(), vault.as_bytes()], wrapped)?;
        Key::from_slice(&key)
    }

    pub fn sign_in(&self, challenge: &SignInChallenge) -> [u8; 64] {
        SigningKey::from_bytes(self.sign_in.as_bytes()).sign(&challenge.message(self.id, SIGN_IN)).to_bytes()
    }

    /// Approves replacing this account's record and the vaults under it (of which
    /// `vaults` is `api::Moved::digest`), with the key it has now: a stolen
    /// session alone must not be able to lock the person out.
    pub fn authorise(&self, challenge: &SignInChallenge, new: &AccountRecord, vaults: &[u8; 32]) -> [u8; 64] {
        let mut message = challenge.message(self.id, REPLACE);
        message.extend(new.digest());
        message.extend(vaults);
        SigningKey::from_bytes(self.sign_in.as_bytes()).sign(&message).to_bytes()
    }
}

/// The server's one-time challenge. `origin` is the address the client itself
/// dialled, never one the server supplied, so an answer can't be relayed.
#[derive(Clone, Debug)]
pub struct SignInChallenge {
    pub origin: String,
    pub device: Uuid,
    pub nonce: [u8; 32],
}

impl SignInChallenge {
    fn message(&self, account: Uuid, purpose: &[u8]) -> Vec<u8> {
        let mut out = purpose.to_vec();
        out.extend(account.as_bytes());
        out.extend(self.device.as_bytes());
        out.extend(self.nonce);
        out.extend((self.origin.len() as u64).to_be_bytes());
        out.extend(self.origin.as_bytes());
        out
    }

    /// The server's side of `Account::sign_in`.
    pub fn verify(&self, account: Uuid, sign_in_key: &[u8], signature: &[u8]) -> Result<()> {
        check_signature(sign_in_key, &self.message(account, SIGN_IN), signature)
    }

    /// The server's side of `Account::authorise`; the key is the current record's.
    pub fn verify_replacement(
        &self,
        new: &AccountRecord,
        vaults: &[u8; 32],
        sign_in_key: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let mut message = self.message(new.account, REPLACE);
        message.extend(new.digest());
        message.extend(vaults);
        check_signature(sign_in_key, &message, signature)
    }
}

fn check_signature(key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let key = <&[u8; 32]>::try_from(key)
        .ok()
        .and_then(|k| VerifyingKey::from_bytes(k).ok())
        .ok_or(Error::Signature)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    key.verify_strict(message, &signature).map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(s: &str) -> SecretString {
        SecretString::new(s)
    }

    #[test]
    fn secret_key_text_survives_retyping_but_not_mistakes() {
        let key = SecretKey::generate();
        let text = key.to_text();
        let t = text.expose();
        assert_eq!(t.len(), 3 + 8 * 5);
        for variant in [t.to_string(), t.to_lowercase(), t.replace('-', " "), format!(" {t}\n")] {
            assert_eq!(SecretKey::from_text(&variant).unwrap().0, key.0);
        }
        for i in 4..t.len() {
            let mut bad = t.as_bytes().to_vec();
            if bad[i] == b'-' {
                continue;
            }
            bad[i] = if bad[i] == b'7' { b'8' } else { b'7' };
            assert!(SecretKey::from_text(std::str::from_utf8(&bad).unwrap()).is_err());
        }
        assert!(SecretKey::from_text("").is_err());
        assert!(SecretKey::from_text("OB1-0000").is_err());
        assert!(SecretKey::from_text("é1é").is_err());
    }

    #[test]
    fn unlocking_needs_both_secrets_and_an_untouched_record() {
        let secret = SecretKey::generate();
        // The same é, composed and decomposed.
        let (account, record) = Account::create(&pw("caf\u{e9} horse"), &secret).unwrap();
        let vault = Uuid::new_v4();
        let key = Key::generate();
        let wrapped = account.wrap_vault_key(vault, &key);

        let again = Account::unlock(&record, &pw("cafe\u{301} horse"), &secret).unwrap();
        assert_eq!(again.unwrap_vault_key(vault, &wrapped).unwrap().as_bytes(), key.as_bytes());
        assert!(again.unwrap_vault_key(Uuid::new_v4(), &wrapped).is_err());

        assert!(Account::unlock(&record, &pw("wrong"), &secret).is_err());
        assert!(Account::unlock(&record, &pw("caf\u{e9} horse"), &SecretKey::generate()).is_err());
        let mut other = record.clone();
        other.account = Uuid::new_v4();
        assert!(Account::unlock(&other, &pw("caf\u{e9} horse"), &secret).is_err());
    }

    #[test]
    fn weak_or_hostile_kdf_settings_are_refused() {
        let secret = SecretKey::generate();
        let (_, record) = Account::create(&pw("x"), &secret).unwrap();
        for (memory_kib, iterations, parallelism) in
            [(8, 1, 1), (65535, 3, 4), (65536, 2, 4), (u32::MAX, 3, 4), (65536, u32::MAX, 4), (65536, 3, 0)]
        {
            let mut bad = record.clone();
            bad.kdf = KdfParams { memory_kib, iterations, parallelism };
            assert_eq!(Account::unlock(&bad, &pw("x"), &secret).unwrap_err(), Error::KdfPolicy);
        }
    }

    #[test]
    fn renewing_leaves_the_old_keys_good_for_nothing() {
        let (secret, vault) = (SecretKey::generate(), Uuid::new_v4());
        let (old, was) = Account::create(&pw("same"), &secret).unwrap();
        // Even with the same password and secret key.
        let (new, now) = old.renew(&pw("same"), &secret).unwrap();
        assert_eq!((old.id, was.account), (new.id, now.account));
        assert_ne!(was.sign_in_key, now.sign_in_key);
        let wrapped = new.wrap_vault_key(vault, &Key::generate());
        assert!(old.unwrap_vault_key(vault, &wrapped).is_err());
        let again = Account::unlock(&now, &pw("same"), &secret).unwrap();
        assert!(again.unwrap_vault_key(vault, &wrapped).is_ok());
        let challenge =
            SignInChallenge { origin: "https://v.example".into(), device: Uuid::new_v4(), nonce: random() };
        assert!(challenge.verify(old.id, &now.sign_in_key, &old.sign_in(&challenge)).is_err());
    }

    #[test]
    fn sign_in_is_bound_to_server_device_account_and_nonce() {
        let (account, record) = Account::create(&pw("x"), &SecretKey::generate()).unwrap();
        let challenge = SignInChallenge {
            origin: "https://vault.example".into(),
            device: Uuid::new_v4(),
            nonce: random(),
        };
        let signature = account.sign_in(&challenge);
        let check = |c: &SignInChallenge, id| c.verify(id, &record.sign_in_key, &signature);
        assert!(check(&challenge, account.id).is_ok());
        assert!(check(&challenge, Uuid::new_v4()).is_err());
        assert!(
            check(
                &SignInChallenge { origin: "https://evil.example".into(), ..challenge.clone() },
                account.id
            )
            .is_err()
        );
        assert!(check(&SignInChallenge { device: Uuid::new_v4(), ..challenge.clone() }, account.id).is_err());
        assert!(check(&SignInChallenge { nonce: random(), ..challenge.clone() }, account.id).is_err());
        assert!(challenge.verify(account.id, &[0; 32], &signature).is_err());
    }

    #[test]
    fn replacing_the_record_needs_its_own_signature() {
        let secret = SecretKey::generate();
        let (account, old) = Account::create(&pw("x"), &secret).unwrap();
        let (_, new) = account.renew(&pw("y"), &secret).unwrap();
        new.check().unwrap();
        let c = SignInChallenge {
            origin: "https://vault.example".into(),
            device: Uuid::new_v4(),
            nonce: random(),
        };
        let vaults = [3; 32];
        let signature = account.authorise(&c, &new, &vaults);
        assert!(c.verify_replacement(&new, &vaults, &old.sign_in_key, &signature).is_ok());
        assert!(c.verify_replacement(&new, &[4; 32], &old.sign_in_key, &signature).is_err());
        let mut altered = new.clone();
        altered.wrapped_key[30] ^= 1;
        assert!(c.verify_replacement(&altered, &vaults, &old.sign_in_key, &signature).is_err());
        assert!(c.verify_replacement(&new, &vaults, &old.sign_in_key, &account.sign_in(&c)).is_err());
        assert!(c.verify(account.id, &old.sign_in_key, &signature).is_err());
    }
}

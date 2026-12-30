//! Items as the server sees them, and the manifest that keeps it honest.
//!
//! Every change to a vault writes a new manifest: an encrypted list of each
//! item's revision and ciphertext hash, one version on from the last. The
//! server accepts a commit only if it follows the version it holds, and a
//! client accepts a manifest only if it follows the last one it saw. The
//! server therefore cannot swap, drop or roll back single items at all, nor
//! roll back the whole vault for a device that has seen it before.

use crate::{
    Error, Result, envelope,
    item::Item,
    secret::{Key, SecretString},
};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;
use zeroize::Zeroizing;

pub type Hash = [u8; 32];

pub fn hash(sealed: &[u8]) -> Hash {
    Sha256::digest(sealed).into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub revision: u64,
    pub hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u64,
    /// Hash of the sealed manifest before this one.
    pub previous: Option<Hash>,
    pub items: BTreeMap<Uuid, Entry>,
    /// The keys this vault had before, newest first. A device that missed the
    /// change needs them for its own copy and unsent changes; whoever can read
    /// this could read what they opened.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<SecretString>,
}

const RETIRED: usize = 20;

/// The newest manifest a device has accepted. Kept with its local cache.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub hash: Hash,
    pub manifest: Manifest,
}

pub enum Change<'a> {
    Put(Uuid, &'a Item),
    Delete(Uuid),
}

/// Sent to the server in one piece; it stores all of it or none.
#[derive(Debug)]
pub struct Commit {
    pub version: u64,
    pub manifest: Vec<u8>,
    pub items: Vec<(Uuid, Vec<u8>)>,
    pub deleted: Vec<Uuid>,
    /// Becomes the device's checkpoint once the server has accepted the commit.
    pub checkpoint: Checkpoint,
}

#[derive(Debug)]
pub struct Vault {
    pub id: Uuid,
    key: Key,
}

const ITEM: &str = "item";
const MANIFEST: &str = "manifest";

impl Vault {
    pub fn new(id: Uuid, key: Key) -> Self {
        Self { id, key }
    }

    /// For what a device keeps beside its cache: unsent changes and its session.
    pub fn seal_local(&self, what: &str, plaintext: &[u8]) -> Vec<u8> {
        envelope::seal(&self.key, "local", &[self.id.as_bytes(), what.as_bytes()], plaintext)
    }

    pub fn open_local(&self, what: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        envelope::open(&self.key, "local", &[self.id.as_bytes(), what.as_bytes()], sealed)
    }

    pub fn commit(&self, base: Option<&Checkpoint>, changes: &[Change<'_>]) -> Result<Commit> {
        let manifest = Manifest {
            version: base.map_or(1, |b| b.manifest.version + 1),
            previous: base.map(|b| b.hash),
            items: base.map(|b| b.manifest.items.clone()).unwrap_or_default(),
            retired: base.map(|b| b.manifest.retired.clone()).unwrap_or_default(),
        };
        self.build(manifest, changes)
    }

    /// The same vault under `new`'s key. `items` is all of them, sealed again.
    pub fn move_to(&self, new: &Vault, base: &Checkpoint, items: &[Change<'_>]) -> Result<Commit> {
        let mut retired = vec![SecretString::new(BASE64.encode(self.key.as_bytes()))];
        retired.extend(base.manifest.retired.iter().take(RETIRED - 1).cloned());
        let manifest = Manifest {
            version: base.manifest.version + 1,
            previous: Some(base.hash),
            items: BTreeMap::new(),
            retired,
        };
        new.build(manifest, items)
    }

    /// The vault as it was when `sealed` was its manifest, under whichever key it
    /// had then. None if this isn't what became of it.
    pub fn before(&self, now: &Checkpoint, version: u64, sealed: &[u8]) -> Option<(Vault, Checkpoint)> {
        let retired = now.manifest.retired.iter().filter_map(|k| {
            let bytes = Zeroizing::new(BASE64.decode(k.expose().as_bytes()).ok()?);
            Key::from_slice(&bytes).ok()
        });
        std::iter::once(self.key.clone()).chain(retired).find_map(|key| {
            let vault = Vault::new(self.id, key);
            let then = vault.accept(None, version, sealed).ok()?;
            Some((vault, then))
        })
    }

    fn build(&self, mut manifest: Manifest, changes: &[Change<'_>]) -> Result<Commit> {
        let mut items = Vec::new();
        let mut deleted = Vec::new();
        for change in changes {
            match change {
                Change::Put(id, item) => {
                    // The vault's version, so a revision is never reused, even
                    // by an item deleted and put back.
                    let revision = manifest.version;
                    let json = Zeroizing::new(serde_json::to_vec(item).map_err(|_| Error::Invalid("item"))?);
                    let sealed = envelope::seal(
                        &self.key,
                        ITEM,
                        &[self.id.as_bytes(), id.as_bytes(), &revision.to_be_bytes()],
                        &json,
                    );
                    manifest.items.insert(*id, Entry { revision, hash: hash(&sealed) });
                    items.push((*id, sealed));
                }
                Change::Delete(id) => {
                    manifest.items.remove(id);
                    deleted.push(*id);
                }
            }
        }
        let json = Zeroizing::new(serde_json::to_vec(&manifest).map_err(|_| Error::Invalid("manifest"))?);
        let sealed = envelope::seal(
            &self.key,
            MANIFEST,
            &[self.id.as_bytes(), &manifest.version.to_be_bytes()],
            &json,
        );
        Ok(Commit {
            version: manifest.version,
            checkpoint: Checkpoint { hash: hash(&sealed), manifest },
            manifest: sealed,
            items,
            deleted,
        })
    }

    /// Checks a manifest from the server (or the cache) against the last one seen.
    pub fn accept(&self, seen: Option<&Checkpoint>, version: u64, sealed: &[u8]) -> Result<Checkpoint> {
        let json =
            envelope::open(&self.key, MANIFEST, &[self.id.as_bytes(), &version.to_be_bytes()], sealed)?;
        let manifest: Manifest = serde_json::from_slice(&json).map_err(|_| Error::Invalid("manifest"))?;
        if manifest.version != version {
            return Err(Error::ManifestMismatch);
        }
        let new = Checkpoint { hash: hash(sealed), manifest };
        if let Some(seen) = seen {
            let old = &seen.manifest;
            let forked = version == old.version && new.hash != seen.hash
                || version == old.version + 1 && new.manifest.previous != Some(seen.hash);
            let older_item = old
                .items
                .iter()
                .any(|(id, was)| new.manifest.items.get(id).is_some_and(|now| now.revision < was.revision));
            if version < old.version || forked || older_item {
                return Err(Error::Rollback);
            }
        }
        Ok(new)
    }

    pub fn open_item(&self, at: &Checkpoint, id: Uuid, sealed: &[u8]) -> Result<Item> {
        let entry = at.manifest.items.get(&id).ok_or(Error::ManifestMismatch)?;
        if hash(sealed) != entry.hash {
            return Err(Error::ManifestMismatch);
        }
        let json = envelope::open(
            &self.key,
            ITEM,
            &[self.id.as_bytes(), id.as_bytes(), &entry.revision.to_be_bytes()],
            sealed,
        )?;
        serde_json::from_slice(&json).map_err(|_| Error::Invalid("item"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretString;

    fn item(password: &str) -> Item {
        Item { title: "Example".into(), password: SecretString::new(password), ..Item::default() }
    }
    fn vault() -> Vault {
        Vault::new(Uuid::new_v4(), Key::generate())
    }

    #[test]
    fn commits_chain_and_items_open() {
        let (v, a, b) = (vault(), Uuid::new_v4(), Uuid::new_v4());
        let one = v.commit(None, &[Change::Put(a, &item("1")), Change::Put(b, &item("b"))]).unwrap();
        let seen = v.accept(None, 1, &one.manifest).unwrap();
        assert_eq!(seen, one.checkpoint);
        assert_eq!(v.open_item(&seen, a, &one.items[0].1).unwrap(), item("1"));

        let two = v.commit(Some(&seen), &[Change::Put(a, &item("2")), Change::Delete(b)]).unwrap();
        let now = v.accept(Some(&seen), 2, &two.manifest).unwrap();
        assert_eq!(v.open_item(&now, a, &two.items[0].1).unwrap(), item("2"));
        // The old ciphertext, a deleted item and a swapped one are all refused.
        assert_eq!(v.open_item(&now, a, &one.items[0].1), Err(Error::ManifestMismatch));
        assert_eq!(v.open_item(&now, b, &one.items[1].1), Err(Error::ManifestMismatch));
        assert_eq!(v.open_item(&seen, b, &one.items[0].1), Err(Error::ManifestMismatch));
    }

    #[test]
    fn rollbacks_forks_and_relabelled_manifests_are_caught() {
        let (v, a) = (vault(), Uuid::new_v4());
        let one = v.commit(None, &[Change::Put(a, &item("1"))]).unwrap();
        let two = v.commit(Some(&one.checkpoint), &[Change::Put(a, &item("2"))]).unwrap();
        let fork = v.commit(Some(&one.checkpoint), &[Change::Put(a, &item("x"))]).unwrap();
        let after_fork = v.commit(Some(&fork.checkpoint), &[]).unwrap();
        let seen = Some(&two.checkpoint);
        assert!(v.accept(seen, 2, &two.manifest).is_ok());
        assert_eq!(v.accept(seen, 1, &one.manifest), Err(Error::Rollback));
        assert_eq!(v.accept(seen, 2, &fork.manifest), Err(Error::Rollback));
        assert_eq!(v.accept(seen, 3, &after_fork.manifest), Err(Error::Rollback));
        assert_eq!(v.accept(seen, 3, &one.manifest), Err(Error::Decrypt));
        assert_eq!(vault().accept(None, 1, &one.manifest), Err(Error::Decrypt));
    }

    #[test]
    fn a_vault_can_change_its_key_and_still_be_followed() {
        let (old, new, a) = (vault(), Key::generate(), Uuid::new_v4());
        let new = Vault::new(old.id, new);
        let one = old.commit(None, &[Change::Put(a, &item("1"))]).unwrap();
        let two = old.move_to(&new, &one.checkpoint, &[Change::Put(a, &item("1"))]).unwrap();
        // The old key opens nothing written since.
        assert_eq!(old.accept(Some(&one.checkpoint), 2, &two.manifest), Err(Error::Decrypt));
        assert_eq!(old.open_item(&two.checkpoint, a, &two.items[0].1), Err(Error::Decrypt));
        // The new one follows on from what was there, and refuses to go back.
        let at = new.accept(Some(&one.checkpoint), 2, &two.manifest).unwrap();
        assert_eq!(new.open_item(&at, a, &two.items[0].1).unwrap(), item("1"));
        let three = new.commit(Some(&at), &[]).unwrap();
        let (was, then) = new.before(&three.checkpoint, 1, &one.manifest).unwrap();
        assert_eq!((then, was.key.as_bytes()), (one.checkpoint, old.key.as_bytes()));
        assert!(new.before(&three.checkpoint, 2, &two.manifest).is_some());
        assert!(new.before(&three.checkpoint, 1, &vault().commit(None, &[]).unwrap().manifest).is_none());
        assert!(!format!("{:?}", three.checkpoint).contains(at.manifest.retired[0].expose()));
    }

    #[test]
    fn a_device_several_versions_behind_catches_up() {
        let (v, a) = (vault(), Uuid::new_v4());
        let one = v.commit(None, &[Change::Put(a, &item("1"))]).unwrap();
        let two = v.commit(Some(&one.checkpoint), &[Change::Put(a, &item("2"))]).unwrap();
        let three = v.commit(Some(&two.checkpoint), &[Change::Delete(a)]).unwrap();
        assert!(v.accept(Some(&one.checkpoint), 3, &three.manifest).is_ok());
    }

    #[test]
    fn fields_from_a_newer_version_survive() {
        let json = r#"{"title":"t","future":{"a":[1]}}"#;
        let item: Item = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_value(&item).unwrap()["future"]["a"][0], 1);
    }

    #[test]
    fn debug_output_has_no_secrets() {
        let mut i = item("hunter2");
        i.set_password(SecretString::new("hunter3"), 5);
        assert_eq!(i.password_history.len(), 1);
        assert!(!format!("{i:?} {:?}", vault()).contains("hunter"));
    }
}

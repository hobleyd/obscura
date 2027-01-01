//! Everything an Obscura client does apart from drawing, networking and
//! storage, which each platform does its own way.
//!
//! The platform saves `Client::profile` after every change and makes the
//! requests; this decides what they say and whether to believe the answers.

pub mod android;
pub mod facade;
pub mod hints;
pub mod passkeys;

use data_encoding::BASE64;
use obscura_core::{
    Error, Result, Uuid,
    account::{Account, AccountRecord, SecretKey, SignInChallenge},
    api::{
        CommitRequest, Device, Moved, NewVault, Register, ReplaceRecord, SignIn, VaultContents, VaultSummary,
    },
    b64,
    generate::Recipe,
    item::{Item, Settings},
    matching::{Match, Proposal, Target},
    secret::{Key, SecretString},
    strength,
    vault::{Change, Checkpoint, Commit, Vault, hash},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What a device keeps on disk. The vault's contents, unsent changes and the
/// session are sealed; the secret key is not, so the disk itself should be
/// encrypted, and platforms with a keychain must keep that one field there.
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub server: String,
    pub record: AccountRecord,
    pub secret_key: SecretString,
    pub device: Uuid,
    pub device_name: String,
    pub vault: Cached,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Cached {
    pub id: Uuid,
    #[serde(with = "b64")]
    wrapped_key: Vec<u8>,
    /// 0 before the first sync.
    version: u64,
    #[serde(with = "b64")]
    manifest: Vec<u8>,
    items: BTreeMap<Uuid, Sealed>,
    #[serde(with = "b64")]
    pending: Vec<u8>,
    #[serde(with = "b64")]
    token: Vec<u8>,
    /// `Known`, sealed. Empty until the first look.
    #[serde(default, with = "b64")]
    devices: Vec<u8>,
}

/// The devices this one has seen signed in to the account.
#[derive(Default, Serialize, Deserialize)]
struct Known {
    all: BTreeSet<Uuid>,
    /// Those the person hasn't been told of, or hasn't dealt with.
    new: Vec<Device>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
struct Sealed(#[serde(with = "b64")] Vec<u8>);

/// A change not yet on the server.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Pending {
    id: Uuid,
    /// None deletes it.
    item: Option<Item>,
    /// The revision it was made from; 0 for a new item.
    base: u64,
}

pub struct Client {
    profile: Profile,
    account: Account,
    vault: Vault,
    seen: Option<Checkpoint>,
    items: BTreeMap<Uuid, Item>,
    pending: Vec<Pending>,
    sending: Option<(Commit, Vec<Pending>)>,
    /// What `rotated` changes over to.
    moving: Option<Box<Client>>,
    /// The copy this device had before the account's keys changed, until `apply`
    /// has checked that the vault follows from it.
    before: Option<Cached>,
}

/// New keys, before anything uses them. Holds secrets: memory only.
#[derive(Serialize, Deserialize)]
pub struct Plan {
    record: AccountRecord,
    pub secret_key: SecretString,
    session: SecretString,
}

/// A line in a list. No secrets.
#[derive(Clone, Debug, Serialize)]
pub struct Row {
    pub id: Uuid,
    pub title: String,
    pub username: String,
    pub folder: String,
    /// 2 belongs here, 1 needs confirming, 0 doesn't.
    pub matches: u8,
    pub password: bool,
    pub totp: bool,
    pub passkey: bool,
}

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Synced {
    /// Changes made here and elsewhere at once: both versions were kept.
    pub conflicts: usize,
}

const PENDING: &str = "pending";
const TOKEN: &str = "token";
const DEVICES: &str = "devices";

impl Client {
    /// A new account. Send the `Register`, and keep nothing if it's refused.
    /// `breaches` answers `strength::breach_query`.
    pub fn create(
        server: &str,
        invite: &str,
        password: &SecretString,
        breaches: &str,
        device_name: &str,
    ) -> Result<(Self, Register)> {
        strength::accept(password, breaches)?;
        let server = obscura_core::api::origin(server)?;
        let secret = SecretKey::generate();
        let (account, record) = Account::create(password, &secret)?;
        let key = Key::generate();
        let id = Uuid::new_v4();
        let wrapped_key = account.wrap_vault_key(id, &key);
        let vault = Vault::new(id, key);
        let first = vault.commit(None, &[])?;
        let register = Register {
            invite: invite.trim().into(),
            record: record.clone(),
            vault: NewVault { id, wrapped_key: wrapped_key.clone(), first: (&first).into() },
        };
        let mut client =
            Self::assemble(server, record, &secret, account, device_name, id, wrapped_key, vault);
        client.profile.vault.version = first.version;
        client.profile.vault.manifest = first.manifest;
        client.seen = Some(first.checkpoint);
        client.store_pending()?;
        Ok((client, register))
    }

    /// A new device for an existing account, step one: check the password and
    /// answer a sign-in challenge, to be allowed to ask for the vaults.
    pub fn join(
        server: &str,
        record: AccountRecord,
        secret_key: &str,
        password: &SecretString,
        device_name: &str,
    ) -> Result<Joining> {
        let secret = SecretKey::from_text(secret_key)?;
        let account = Account::unlock(&record, password, &secret)?;
        Ok(Joining {
            server: obscura_core::api::origin(server)?,
            record,
            secret,
            account,
            device: Uuid::new_v4(),
            device_name: device_name.into(),
            before: None,
        })
    }

    /// `join` for a device that was already here, once the account's keys have
    /// changed. Its unsent changes come too. `secret_key` is None if the kit is
    /// the one it had.
    pub fn rejoin(
        profile: Profile,
        record: AccountRecord,
        secret_key: Option<&str>,
        password: &SecretString,
    ) -> Result<Joining> {
        if record.account != profile.record.account {
            return Err(Error::Invalid("account"));
        }
        let secret_key = secret_key.unwrap_or(profile.secret_key.expose());
        let joining = Self::join(&profile.server, record, secret_key, password, &profile.device_name)?;
        Ok(Joining { device: profile.device, before: Some(profile.vault), ..joining })
    }

    /// Whether the server's record is the one this device knows.
    pub fn is_current(&self, record: &AccountRecord) -> bool {
        self.profile.record == *record
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        server: String,
        record: AccountRecord,
        secret: &SecretKey,
        account: Account,
        device_name: &str,
        id: Uuid,
        wrapped_key: Vec<u8>,
        vault: Vault,
    ) -> Self {
        let cached = Cached {
            id,
            wrapped_key,
            version: 0,
            manifest: vec![],
            items: BTreeMap::new(),
            pending: vec![],
            token: vec![],
            devices: vec![],
        };
        let profile = Profile {
            server,
            record,
            secret_key: secret.to_text(),
            device: Uuid::new_v4(),
            device_name: device_name.into(),
            vault: cached,
        };
        Self {
            profile,
            account,
            vault,
            seen: None,
            items: BTreeMap::new(),
            pending: vec![],
            sending: None,
            moving: None,
            before: None,
        }
    }

    /// Works offline: everything needed is in the profile.
    pub fn unlock(profile: Profile, password: &SecretString) -> Result<Self> {
        let secret = SecretKey::from_text(profile.secret_key.expose())?;
        let account = Account::unlock(&profile.record, password, &secret)?;
        Self::load(profile, account)
    }

    /// From `session`, for a client that was unloaded while unlocked.
    pub fn resume(profile: Profile, session: &[u8]) -> Result<Self> {
        let account = Account::from_session(profile.record.account, session)?;
        Self::load(profile, account)
    }

    /// Whether this is the master password, without unlocking anything.
    pub fn check_password(&self, password: &SecretString) -> bool {
        SecretKey::from_text(self.profile.secret_key.expose())
            .and_then(|secret| Account::unlock(&self.profile.record, password, &secret))
            .is_ok()
    }

    fn load(profile: Profile, account: Account) -> Result<Self> {
        let cached = &profile.vault;
        let vault = Vault::new(cached.id, account.unwrap_vault_key(cached.id, &cached.wrapped_key)?);
        let (mut seen, mut items) = (None, BTreeMap::new());
        if cached.version > 0 {
            let at = vault.accept(None, cached.version, &cached.manifest)?;
            items = open_all(&vault, &at, &cached.items)?;
            seen = Some(at);
        }
        let pending = if cached.pending.is_empty() {
            vec![]
        } else {
            let json = vault.open_local(PENDING, &cached.pending)?;
            serde_json::from_slice(&json).map_err(|_| Error::Invalid("unsent changes"))?
        };
        Ok(Self { profile, account, vault, seen, items, pending, sending: None, moving: None, before: None })
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The unlocked keys. Memory only, never disk.
    pub fn session(&self) -> zeroize::Zeroizing<Vec<u8>> {
        self.account.to_session()
    }

    // ---- signing in ----

    pub fn sign_in(&self, nonce: &[u8]) -> Result<SignIn> {
        sign_in(&self.account, &self.profile.server, self.profile.device, &self.profile.device_name, nonce)
    }

    pub fn set_token(&mut self, token: &str) {
        self.profile.vault.token = self.vault.seal_local(TOKEN, token.as_bytes());
    }

    pub fn token(&self) -> Option<SecretString> {
        let token = self.vault.open_local(TOKEN, &self.profile.vault.token).ok()?;
        Some(SecretString::new(std::str::from_utf8(&token).ok()?))
    }

    // ---- syncing ----

    /// Ask the server for what changed after this.
    pub fn version(&self) -> u64 {
        self.profile.vault.version
    }

    /// Takes in the server's answer, or refuses all of it.
    pub fn apply(&mut self, got: VaultContents) -> Result<Synced> {
        let mut was = BTreeMap::new();
        if let Some(before) = &self.before {
            let now = self.vault.accept(None, got.version, &got.manifest)?;
            (self.seen, self.pending, was) = follow(&self.vault, &now, before)?;
        }
        let at = self.vault.accept(self.seen.as_ref(), got.version, &got.manifest)?;
        let mut sealed = self.profile.vault.items.clone();
        sealed.extend(got.items.into_iter().map(|i| (i.id, Sealed(i.sealed))));
        sealed.retain(|id, _| at.manifest.items.contains_key(id));
        let items = open_all(&self.vault, &at, &sealed)?;

        let mut conflicts = 0;
        let mut pending = Vec::new();
        let settings = self.settings_id();
        for mut p in std::mem::take(&mut self.pending) {
            let now = at.manifest.items.get(&p.id).map_or(0, |e| e.revision);
            // Only sealed again, with the new key.
            if was.get(&p.id).is_some_and(|old| items.get(&p.id) == Some(old)) {
                p.base = now;
            }
            if now != p.base {
                match (&mut p.item, items.get(&p.id)) {
                    // Already there: we sent it and never heard back.
                    (Some(mine), Some(theirs)) if mine == theirs => continue,
                    // There can only be one of these: whichever was chosen last.
                    (Some(mine), Some(theirs)) if p.id == settings => {
                        if mine.modified <= theirs.modified {
                            continue;
                        }
                        p.base = now;
                    }
                    (Some(mine), Some(_)) => {
                        mine.title.push_str(" (conflicting copy)");
                        p.id = Uuid::new_v4();
                        p.base = 0;
                        conflicts += 1;
                    }
                    // Deleted elsewhere but changed here: the change wins.
                    (Some(_), None) => p.base = 0,
                    // Changed elsewhere but deleted here: likewise.
                    (None, Some(_)) => {
                        conflicts += 1;
                        continue;
                    }
                    (None, None) => continue,
                }
            }
            pending.push(p);
        }
        self.pending = pending;
        self.profile.vault.version = got.version;
        self.profile.vault.manifest = got.manifest;
        self.profile.vault.items = sealed;
        self.items = items;
        self.seen = Some(at);
        self.sending = None;
        self.moving = None;
        self.before = None;
        self.store_pending()?;
        Ok(Synced { conflicts })
    }

    pub fn unsent(&self) -> usize {
        self.pending.len()
    }

    /// The unsent changes, if any. Then call `committed`, or on a conflict
    /// `apply` what the server has and ask again.
    pub fn commit(&mut self) -> Result<Option<CommitRequest>> {
        if self.pending.is_empty() || self.seen.is_none() {
            return Ok(None);
        }
        let changes: Vec<_> = self
            .pending
            .iter()
            .map(|p| match &p.item {
                Some(item) => Change::Put(p.id, item),
                None => Change::Delete(p.id),
            })
            .collect();
        let commit = self.vault.commit(self.seen.as_ref(), &changes)?;
        let request = (&commit).into();
        self.sending = Some((commit, self.pending.clone()));
        Ok(Some(request))
    }

    pub fn committed(&mut self) -> Result<()> {
        let (commit, sent) = self.sending.take().ok_or(Error::Invalid("commit"))?;
        let cached = &mut self.profile.vault;
        cached.version = commit.version;
        cached.manifest = commit.manifest;
        cached.items.extend(commit.items.into_iter().map(|(id, sealed)| (id, Sealed(sealed))));
        for p in &sent {
            match &p.item {
                Some(item) => drop(self.items.insert(p.id, item.clone())),
                None => {
                    self.items.remove(&p.id);
                    cached.items.remove(&p.id);
                }
            }
        }
        // Anything changed again while it was being sent is still to go.
        self.pending.retain(|p| !sent.contains(p));
        for p in &mut self.pending {
            p.base = commit.checkpoint.manifest.items.get(&p.id).map_or(0, |e| e.revision);
        }
        self.seen = Some(commit.checkpoint);
        self.store_pending()
    }

    // ---- new keys ----

    /// The keys to change to, for a new master password or to shut a device out.
    /// Only a new secret key keeps out someone who has this one, but then every
    /// other device needs it, and the kit in the drawer is out of date: show the
    /// new one before going on, since the answer to `rotate` may never arrive.
    /// `breaches` isn't needed to keep the password there is.
    pub fn plan(
        &self,
        current: &SecretString,
        new: &SecretString,
        breaches: &str,
        new_secret_key: bool,
    ) -> Result<Plan> {
        if !self.check_password(current) {
            return Err(Error::Decrypt);
        }
        if new != current {
            strength::accept(new, breaches)?;
        }
        let secret = if new_secret_key {
            SecretKey::generate()
        } else {
            SecretKey::from_text(self.profile.secret_key.expose())?
        };
        let (account, record) = self.account.renew(new, &secret)?;
        let session = SecretString::new(BASE64.encode(&account.to_session()));
        Ok(Plan { record, secret_key: secret.to_text(), session })
    }

    /// Changes over: every item, unsent changes included, under a new vault key.
    /// Sync first. Then call `rotated`, or on a conflict sync and ask again.
    pub fn rotate(&mut self, plan: &Plan, nonce: &[u8]) -> Result<ReplaceRecord> {
        let base = self.seen.as_ref().ok_or(Error::Invalid("vault"))?;
        let session = zeroize::Zeroizing::new(
            BASE64.decode(plan.session.expose().as_bytes()).map_err(|_| Error::Invalid("session"))?,
        );
        let account = Account::from_session(self.account.id, &session)?;
        let (id, key) = (self.vault.id, Key::generate());
        let wrapped_key = account.wrap_vault_key(id, &key);
        let vault = Vault::new(id, key);
        let items: BTreeMap<Uuid, Item> = self.everything().map(|(id, item)| (id, item.clone())).collect();
        let changes: Vec<_> = items.iter().map(|(id, item)| Change::Put(*id, item)).collect();
        let commit = self.vault.move_to(&vault, base, &changes)?;

        let challenge = challenge(&self.profile.server, self.profile.device, nonce)?;
        let vaults = vec![Moved { id, wrapped_key: wrapped_key.clone(), commit: (&commit).into() }];
        let signature = self.account.authorise(&challenge, &plan.record, &Moved::digest(&vaults)).to_vec();
        let request = ReplaceRecord { record: plan.record.clone(), vaults, nonce: nonce.to_vec(), signature };

        let mut next = Self::assemble(
            self.profile.server.clone(),
            plan.record.clone(),
            &SecretKey::from_text(plan.secret_key.expose())?,
            account,
            &self.profile.device_name,
            id,
            wrapped_key,
            vault,
        );
        next.profile.device = self.profile.device;
        next.profile.vault.version = commit.version;
        next.profile.vault.manifest = commit.manifest;
        next.profile.vault.items =
            commit.items.into_iter().map(|(id, sealed)| (id, Sealed(sealed))).collect();
        next.items = items;
        next.seen = Some(commit.checkpoint);
        // Any other device that comes back has typed the password since: say so.
        next.set_known(&Known { all: [self.profile.device].into(), new: vec![] })?;
        next.sending = None;
        self.sending = None;
        self.moving = Some(Box::new(next));
        Ok(request)
    }

    /// The server did it. This device needs to sign in again, like the rest.
    pub fn rotated(&mut self) -> Result<()> {
        let mut next = *self.moving.take().ok_or(Error::Invalid("change of keys"))?;
        // What changed while the answer was on its way.
        for (id, item) in self.everything() {
            if next.items.get(&id) != Some(item) {
                next.change(id, Some(item.clone()))?;
            }
        }
        let gone: Vec<Uuid> = next.items.keys().copied().filter(|id| self.get(*id).is_none()).collect();
        for id in gone {
            next.change(id, None)?;
        }
        *self = next;
        Ok(())
    }

    // ---- other devices ----

    fn known(&self) -> Option<Known> {
        let json = self.vault.open_local(DEVICES, &self.profile.vault.devices).ok()?;
        serde_json::from_slice(&json).ok()
    }

    fn set_known(&mut self, known: &Known) -> Result<()> {
        let json = serde_json::to_vec(known).map_err(|_| Error::Invalid("devices"))?;
        self.profile.vault.devices = self.vault.seal_local(DEVICES, &json);
        Ok(())
    }

    /// Takes in who the server says is signed in. True if that needs saving. The
    /// first time, everyone there is taken as known; after that, see `new_devices`.
    pub fn saw_devices(&mut self, devices: Vec<Device>) -> Result<bool> {
        let first = self.known().is_none();
        let mut known = self.known().unwrap_or_default();
        let mut found = false;
        for device in devices {
            let unknown = known.all.insert(device.id) && device.id != self.profile.device;
            if unknown && !first {
                known.new.push(device);
                found = true;
            }
        }
        if first || found {
            self.set_known(&known)?;
        }
        Ok(first || found)
    }

    /// Those to tell the person of, until `know_device`. Leaving again doesn't
    /// hide one: it may have a copy of everything.
    pub fn new_devices(&self) -> Vec<Device> {
        self.known().map(|k| k.new).unwrap_or_default()
    }

    pub fn know_device(&mut self, id: Uuid) -> Result<()> {
        let mut known = self.known().unwrap_or_default();
        known.new.retain(|d| d.id != id);
        self.set_known(&known)
    }

    fn store_pending(&mut self) -> Result<()> {
        self.profile.vault.pending = if self.pending.is_empty() {
            vec![]
        } else {
            let json = serde_json::to_vec(&self.pending).map_err(|_| Error::Invalid("unsent changes"))?;
            self.vault.seal_local(PENDING, &zeroize::Zeroizing::new(json))
        };
        Ok(())
    }

    // ---- items ----

    pub fn get(&self, id: Uuid) -> Option<&Item> {
        match self.pending.iter().find(|p| p.id == id) {
            Some(p) => p.item.as_ref(),
            None => self.items.get(&id),
        }
    }

    /// All there is to show.
    pub fn all(&self) -> impl Iterator<Item = (Uuid, &Item)> {
        let settings = self.settings_id();
        self.everything().filter(move |(id, _)| *id != settings)
    }

    fn everything(&self) -> impl Iterator<Item = (Uuid, &Item)> {
        let synced = self.items.iter().filter(|(id, _)| !self.pending.iter().any(|p| p.id == **id));
        let unsent = self.pending.iter().filter_map(|p| Some((p.id, p.item.as_ref()?)));
        synced.map(|(id, item)| (*id, item)).chain(unsent)
    }

    fn change(&mut self, id: Uuid, item: Option<Item>) -> Result<()> {
        self.put(id, item);
        self.store_pending()
    }

    /// `change`, for several before one `store_pending`.
    fn put(&mut self, id: Uuid, item: Option<Item>) {
        match self.pending.iter_mut().find(|p| p.id == id) {
            Some(p) => p.item = item,
            None => {
                let base =
                    self.seen.as_ref().and_then(|s| s.manifest.items.get(&id)).map_or(0, |e| e.revision);
                self.pending.push(Pending { id, item, base });
            }
        }
        // Made and deleted before the server ever heard of it.
        self.pending.retain(|p| p.item.is_some() || p.base != 0);
    }

    // ---- settings ----

    /// The record that holds them. Every device works out the same id, so two
    /// can't make one each.
    fn settings_id(&self) -> Uuid {
        let digest = hash(&[b"obscura settings".as_slice(), self.vault.id.as_bytes()].concat());
        let (id, _) = digest.split_first_chunk().expect("32 bytes");
        obscura_core::custom_id(*id)
    }

    /// How new passwords are made, on all the person's devices.
    pub fn recipe(&self) -> Recipe {
        let chosen = self.get(self.settings_id()).and_then(|i| i.settings.as_ref());
        chosen.map(|s| s.recipe.clone()).unwrap_or_default().tidy()
    }

    pub fn set_recipe(&mut self, recipe: Recipe, now: u64) -> Result<()> {
        let recipe = recipe.tidy();
        if recipe == self.recipe() {
            return Ok(());
        }
        let id = self.settings_id();
        // An Obscura from before this lists it: so that it's clear what it is.
        let new = || Item { title: "Obscura settings".into(), created: now, ..Item::default() };
        let mut item = self.get(id).cloned().unwrap_or_else(new);
        item.settings.get_or_insert_with(Settings::default).recipe = recipe;
        item.modified = now;
        self.change(id, Some(item))
    }

    // ---- folders ----

    /// Those in use, and how many items each holds. Two devices can spell one
    /// differently, so "work" and "Work" are the same.
    pub fn folders(&self) -> Vec<(String, usize)> {
        self.folders_without(&[]).into_values().collect()
    }

    /// The item's folder as `folders` spells it.
    pub fn folder_of(&self, item: &Item) -> String {
        self.folders_without(&[]).remove(&item.folder.to_lowercase()).map(|f| f.0).unwrap_or_default()
    }

    fn folders_without(&self, ids: &[Uuid]) -> BTreeMap<String, (String, usize)> {
        let mut found = BTreeMap::<String, (String, usize)>::new();
        for (_, item) in self.all().filter(|(id, i)| !i.folder.is_empty() && !ids.contains(id)) {
            let entry = found.entry(item.folder.to_lowercase()).or_insert((item.folder.clone(), 0));
            // Whichever comes first, however the items are ordered.
            if item.folder < entry.0 {
                entry.0 = item.folder.clone();
            }
            entry.1 += 1;
        }
        found
    }

    /// Puts items in a folder, or in none if `folder` is empty.
    pub fn file(&mut self, ids: &[Uuid], folder: &str, now: u64) -> Result<()> {
        let folder = tidy(folder);
        let folder = match self.folders_without(ids).remove(&folder.to_lowercase()) {
            Some((spelt, _)) => spelt,
            None => folder,
        };
        let mut moved = Vec::new();
        for id in ids {
            let mut item = self.get(*id).ok_or(Error::Invalid("item"))?.clone();
            if item.folder != folder {
                item.folder = folder.clone();
                item.modified = now;
                moved.push((*id, item));
            }
        }
        for (id, item) in moved {
            self.put(id, Some(item));
        }
        self.store_pending()
    }

    /// Into the other, if there is one called that. An empty `to` takes the
    /// folder away and keeps what was in it.
    pub fn rename_folder(&mut self, from: &str, to: &str, now: u64) -> Result<()> {
        let from = tidy(from).to_lowercase();
        let ids: Vec<Uuid> = self
            .all()
            .filter(|(_, i)| !from.is_empty() && i.folder.to_lowercase() == from)
            .map(|(id, _)| id)
            .collect();
        self.file(&ids, to, now)
    }

    /// Saves a new item, or a new version of one, keeping any password it replaces.
    pub fn save(&mut self, id: Option<Uuid>, mut item: Item, now: u64) -> Result<Uuid> {
        if let Some(old) = id.and_then(|id| self.get(id)) {
            let new = std::mem::replace(&mut item.password, old.password.clone());
            item.password_history = old.password_history.clone();
            item.created = old.created;
            item.set_password(new, now);
        } else if item.created == 0 {
            item.created = now;
        }
        item.modified = now;
        item.folder = tidy(&item.folder);
        let others = self.folders_without(id.as_slice());
        if let Some((spelt, _)) = others.get(&item.folder.to_lowercase()) {
            item.folder = spelt.clone();
        }
        let id = id.unwrap_or_else(Uuid::new_v4);
        self.change(id, Some(item))?;
        Ok(id)
    }

    /// As they are, dates and all.
    pub fn import(&mut self, items: Vec<Item>) -> Result<()> {
        self.pending.extend(items.into_iter().map(|i| Pending {
            id: Uuid::new_v4(),
            item: Some(i),
            base: 0,
        }));
        self.store_pending()
    }

    pub fn delete(&mut self, id: Uuid) -> Result<()> {
        self.delete_all(&[id])
    }

    /// All of them, or none.
    pub fn delete_all(&mut self, ids: &[Uuid]) -> Result<()> {
        if ids.iter().any(|id| self.get(*id).is_none()) {
            return Err(Error::Invalid("item"));
        }
        for id in ids {
            self.put(*id, None);
        }
        self.store_pending()
    }

    /// Those for `target` first. Both they and the rest are by name.
    pub fn list(&self, target: Option<&Target>, search: &str) -> Vec<Row> {
        let words: Vec<String> = search.split_whitespace().map(str::to_lowercase).collect();
        let exact = target.is_some_and(|t| self.has_exact(t));
        let folders = self.folders_without(&[]);
        let mut rows: Vec<Row> = self
            .all()
            .filter(|(_, item)| {
                let mut text = format!("{} {} {}", item.title, item.username, item.folder).to_lowercase();
                for a in &item.associations {
                    text.push(' ');
                    text.push_str(a.name());
                }
                words.iter().all(|w| text.contains(w))
            })
            .map(|(id, item)| Row {
                id,
                title: item.title.clone(),
                username: item.username.clone(),
                folder: folders.get(&item.folder.to_lowercase()).map(|f| f.0.clone()).unwrap_or_default(),
                matches: target.map_or(0, |t| belongs(item.matches(t), exact)),
                password: !item.password.is_empty(),
                totp: !item.totp.is_empty(),
                passkey: !item.passkeys.is_empty(),
            })
            .collect();
        rows.sort_by_cached_key(|r| (r.matches != 2, by_name(&r.title, &r.username)));
        rows
    }

    /// The offer to make when an item is used where it doesn't belong.
    pub fn propose(&self, id: Uuid, target: &Target) -> Result<Option<Proposal>> {
        let item = self.get(id).ok_or(Error::Invalid("item"))?;
        Ok((!self.is_for(id, target)).then(|| item.propose(target)))
    }

    /// Accepts what `propose` offers for the same item and target.
    pub fn associate(&mut self, id: Uuid, target: &Target, now: u64) -> Result<()> {
        let mut item = self.get(id).ok_or(Error::Invalid("item"))?.clone();
        if !self.is_for(id, target) {
            item.accept(item.propose(target), now);
            self.change(id, Some(item))?;
        }
        Ok(())
    }

    pub fn is_for(&self, id: Uuid, target: &Target) -> bool {
        self.get(id).is_some_and(|i| match i.matches(target) {
            Match::Exact => true,
            Match::Site => !self.has_exact(target),
            _ => false,
        })
    }

    fn has_exact(&self, target: &Target) -> bool {
        self.all().any(|(_, i)| i.matches(target) == Match::Exact)
    }
}

/// `Row::matches`. A login for the rest of a site gives way to one for the very
/// address: hosts that share a domain needn't trust each other.
pub(crate) fn belongs(found: Match, exact: bool) -> u8 {
    match found {
        Match::Exact => 2,
        Match::Site if !exact => 2,
        Match::Site | Match::NeedsConfirmation => 1,
        Match::No => 0,
    }
}

/// What lists are sorted by: A to Z, whatever the case. Clients show an item
/// without a name as "Untitled".
pub(crate) fn by_name(title: &str, username: &str) -> (String, String) {
    let title = if title.trim().is_empty() { "Untitled" } else { title.trim() };
    (title.to_lowercase(), username.trim().to_lowercase())
}

/// A folder's name, as typed.
fn tidy(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ")
}

type Followed = (Option<Checkpoint>, Vec<Pending>, BTreeMap<Uuid, Item>);

/// What a device's own copy from before a change of keys says: the last manifest
/// it accepted, so that a rollback is still noticed, its unsent changes, and the
/// items as they were.
fn follow(vault: &Vault, now: &Checkpoint, before: &Cached) -> Result<Followed> {
    if before.version == 0 {
        return Ok((None, vec![], BTreeMap::new()));
    }
    let (old, seen) = vault.before(now, before.version, &before.manifest).ok_or(Error::Rollback)?;
    let items = open_all(&old, &seen, &before.items)?;
    let pending = if before.pending.is_empty() {
        vec![]
    } else {
        let json = old.open_local(PENDING, &before.pending)?;
        serde_json::from_slice(&json).map_err(|_| Error::Invalid("unsent changes"))?
    };
    Ok((Some(seen), pending, items))
}

/// Every item the manifest lists must be there, and be the one it lists.
fn open_all(vault: &Vault, at: &Checkpoint, sealed: &BTreeMap<Uuid, Sealed>) -> Result<BTreeMap<Uuid, Item>> {
    at.manifest
        .items
        .keys()
        .map(|id| {
            let sealed = sealed.get(id).ok_or(Error::ManifestMismatch)?;
            Ok((*id, vault.open_item(at, *id, &sealed.0)?))
        })
        .collect()
}

fn challenge(server: &str, device: Uuid, nonce: &[u8]) -> Result<SignInChallenge> {
    let nonce = nonce.try_into().map_err(|_| Error::Invalid("challenge"))?;
    Ok(SignInChallenge { origin: server.into(), device, nonce })
}

fn sign_in(account: &Account, server: &str, device: Uuid, name: &str, nonce: &[u8]) -> Result<SignIn> {
    let challenge = challenge(server, device, nonce)?;
    Ok(SignIn {
        account: account.id,
        device,
        device_name: name.into(),
        nonce: nonce.to_vec(),
        signature: account.sign_in(&challenge).to_vec(),
    })
}

/// A device whose password was right, waiting to hear which vault it has.
pub struct Joining {
    server: String,
    record: AccountRecord,
    secret: SecretKey,
    account: Account,
    device: Uuid,
    device_name: String,
    before: Option<Cached>,
}

impl Joining {
    pub fn account(&self) -> Uuid {
        self.account.id
    }

    pub fn device(&self) -> Uuid {
        self.device
    }

    pub fn sign_in(&self, nonce: &[u8]) -> Result<SignIn> {
        sign_in(&self.account, &self.server, self.device, &self.device_name, nonce)
    }

    /// Then `apply` the vault's contents.
    pub fn finish(self, vault: &VaultSummary, token: &str) -> Result<Client> {
        let key = self.account.unwrap_vault_key(vault.id, &vault.wrapped_key)?;
        let mut client = Client::assemble(
            self.server,
            self.record,
            &self.secret,
            self.account,
            &self.device_name,
            vault.id,
            vault.wrapped_key.clone(),
            Vault::new(vault.id, key),
        );
        if self.before.as_ref().is_some_and(|b| b.id != vault.id) {
            return Err(Error::Rollback);
        }
        client.before = self.before;
        client.profile.device = self.device;
        client.set_token(token);
        Ok(client)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use obscura_core::api::SealedItem;

    /// Behaves as the real one does (which its own tests check).
    #[derive(Default)]
    struct Server {
        version: u64,
        manifest: Vec<u8>,
        items: BTreeMap<Uuid, (u64, Vec<u8>)>,
    }

    impl Server {
        fn take(&mut self, c: CommitRequest) -> bool {
            if c.version != self.version + 1 {
                return false;
            }
            self.version = c.version;
            self.manifest = c.manifest;
            c.deleted.iter().for_each(|id| drop(self.items.remove(id)));
            self.items.extend(c.items.into_iter().map(|i| (i.id, (c.version, i.sealed))));
            true
        }
        fn since(&self, version: u64) -> VaultContents {
            let items = self.items.iter().filter(|(_, (v, _))| *v > version);
            VaultContents {
                version: self.version,
                manifest: self.manifest.clone(),
                items: items
                    .map(|(id, (_, sealed))| SealedItem { id: *id, sealed: sealed.clone() })
                    .collect(),
            }
        }
        fn sync(&mut self, c: &mut Client) -> Synced {
            let synced = c.apply(self.since(c.version())).unwrap();
            if let Some(request) = c.commit().unwrap() {
                assert!(self.take(request));
                c.committed().unwrap();
            }
            synced
        }
    }

    const GOOD: &str = "lantern gravel mosaic otter";
    const OTHER: &str = "velvet quarry thimble oak";

    /// For tests elsewhere that only need a vault.
    pub fn created(server: &str, password: &str) -> (Client, Register) {
        Client::create(server, "code", &pw(password), &strength::no_breaches(), "A").unwrap()
    }

    fn pw(s: &str) -> SecretString {
        SecretString::new(s)
    }
    fn item(title: &str, password: &str) -> Item {
        Item { title: title.into(), password: pw(password), ..Item::default() }
    }
    fn titles(c: &Client) -> Vec<String> {
        c.list(None, "").into_iter().map(|r| r.title).collect()
    }
    /// As if the program had closed: through JSON, and the password again.
    fn reopen(c: Client) -> Client {
        let json = serde_json::to_string(c.profile()).unwrap();
        Client::unlock(serde_json::from_str(&json).unwrap(), &pw(GOOD)).unwrap()
    }

    #[test]
    fn settings_are_the_same_everywhere_and_the_last_choice_wins() {
        let (mut server, mut a, mut b) = two_devices();
        let words = |words| Recipe { words, ..Recipe::default() };
        a.set_recipe(Recipe::default(), 1).unwrap();
        assert_eq!(a.unsent(), 0, "nothing chosen, nothing to send");
        a.set_recipe(words(7), 10).unwrap();
        assert_eq!(reopen(a).recipe(), words(7));

        let (mut server2, mut a, mut b2) = two_devices();
        a.set_recipe(words(7), 10).unwrap();
        server2.sync(&mut a);
        server2.sync(&mut b2);
        assert_eq!((b2.recipe(), b2.all().count(), b2.list(None, "").len()), (words(7), 0, 0));
        assert!(b2.hints().is_empty());

        // Both at once: the later one, whichever gets there first.
        for (at_a, at_b, left) in [(20, 30, 9), (50, 40, 8)] {
            a.set_recipe(words(8), at_a).unwrap();
            b2.set_recipe(words(9), at_b).unwrap();
            server2.sync(&mut a);
            assert_eq!(server2.sync(&mut b2).conflicts, 0);
            server2.sync(&mut a);
            assert_eq!((a.recipe(), b2.recipe()), (words(left), words(left)));
            assert_eq!((a.unsent(), b2.unsent(), a.everything().count()), (0, 0, 1));
        }

        // Each for the first time, before hearing of the other.
        b.set_recipe(words(4), 5).unwrap();
        server.sync(&mut b);
        assert_eq!(b.recipe(), words(4));

        // And through a change of keys.
        let plan = a.plan(&pw(GOOD), &pw(OTHER), &strength::no_breaches(), false).unwrap();
        a.rotate(&plan, &[0; 32]).unwrap();
        a.rotated().unwrap();
        assert_eq!((a.recipe(), a.all().count(), a.unsent()), (words(8), 0, 0));
    }

    fn two_devices() -> (Server, Client, Client) {
        let mut server = Server::default();
        let (mut a, register) = created("https://v.example/", GOOD);
        assert!(server.take(register.vault.first));
        server.sync(&mut a);
        let key = a.profile.secret_key.expose().to_owned();
        let joining = Client::join("https://v.example", register.record, &key, &pw(GOOD), "B").unwrap();
        let summary =
            VaultSummary { id: register.vault.id, wrapped_key: register.vault.wrapped_key, version: 1 };
        let mut b = joining.finish(&summary, "token").unwrap();
        server.sync(&mut b);
        (server, a, b)
    }

    #[test]
    fn devices_sync_and_the_cache_opens_offline() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p1"), 10).unwrap();
        server.sync(&mut a);
        server.sync(&mut b);
        let b = reopen(b);
        assert_eq!(b.get(id).unwrap().password, pw("p1"));
        assert_eq!(b.token().unwrap(), pw("token"));
        let resumed = Client::resume(b.profile.clone(), &b.session()).unwrap();
        assert_eq!(titles(&resumed), ["One"]);
        assert!(b.check_password(&pw(GOOD)) && !b.check_password(&pw("x")));
        assert!(Client::unlock(b.profile.clone(), &pw("x")).is_err());
    }

    #[test]
    fn changes_made_offline_survive_a_restart_and_go_later() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p1"), 10).unwrap();
        a.save(Some(id), item("One", "p2"), 11).unwrap();
        let gone = a.save(None, item("Never sent", ""), 11).unwrap();
        a.delete(gone).unwrap();
        let mut a = reopen(a);
        assert_eq!(a.unsent(), 1);
        server.sync(&mut a);
        assert_eq!(a.unsent(), 0);
        server.sync(&mut b);
        let got = b.get(id).unwrap();
        assert_eq!((got.password.clone(), got.password_history[0].password.clone()), (pw("p2"), pw("p1")));
        assert_eq!((got.created, got.modified), (10, 11));

        b.delete(id).unwrap();
        server.sync(&mut b);
        server.sync(&mut a);
        assert!(titles(&reopen(a)).is_empty());
    }

    #[test]
    fn a_conflict_keeps_both() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p"), 1).unwrap();
        server.sync(&mut a);
        server.sync(&mut b);
        a.save(Some(id), item("One", "from a"), 2).unwrap();
        b.save(Some(id), item("One", "from b"), 2).unwrap();
        server.sync(&mut a);
        // b sends without looking first, is refused, and looks.
        let request = b.commit().unwrap().unwrap();
        assert!(!server.take(request));
        assert_eq!(server.sync(&mut b).conflicts, 1);
        server.sync(&mut a);
        for c in [&a, &b] {
            assert_eq!(titles(c), ["One", "One (conflicting copy)"]);
            assert_eq!(c.get(id).unwrap().password, pw("from a"));
        }

        // Deleted in one place and changed in the other: never lost.
        a.delete(id).unwrap();
        b.save(Some(id), item("One", "again"), 3).unwrap();
        server.sync(&mut b);
        assert_eq!(server.sync(&mut a).conflicts, 1);
        assert_eq!(a.get(id).unwrap().password, pw("again"));
        a.save(Some(id), item("One", "more"), 4).unwrap();
        b.delete(id).unwrap();
        server.sync(&mut b);
        server.sync(&mut a);
        server.sync(&mut b);
        assert_eq!(b.get(id).unwrap().password, pw("more"));
    }

    impl Server {
        /// `rotate`, as the server carries it out; the answer never arrives.
        fn rotate(&mut self, c: &mut Client, plan: &Plan) -> (AccountRecord, VaultSummary) {
            let request = c.rotate(plan, &[7; 32]).unwrap();
            let [moved] = <[Moved; 1]>::try_from(request.vaults).unwrap();
            self.items.clear();
            assert!(self.take(moved.commit));
            let summary =
                VaultSummary { id: moved.id, wrapped_key: moved.wrapped_key, version: self.version };
            (request.record, summary)
        }
    }

    #[test]
    fn new_keys_shut_out_a_device_and_let_the_others_back() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p1"), 1).unwrap();
        let two = a.save(None, item("Two", "x"), 1).unwrap();
        server.sync(&mut a);
        server.sync(&mut b);
        let stolen = Client::resume(b.profile.clone(), &b.session()).unwrap();
        // Unsent on both when the keys change.
        a.save(Some(two), item("Two", "y"), 2).unwrap();
        b.save(Some(id), item("One", "p2"), 2).unwrap();
        let b = reopen(b);

        assert!(a.plan(&pw("x"), &pw(OTHER), &strength::no_breaches(), true).is_err());
        let weak = a.plan(&pw(GOOD), &pw("password1234"), &strength::no_breaches(), true);
        assert_eq!(weak.err(), Some(Error::WeakPassword));
        let plan = a.plan(&pw(GOOD), &pw(OTHER), &strength::no_breaches(), true).unwrap();
        let plan: Plan = serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
        let (record, summary) = server.rotate(&mut a, &plan);
        // Changed while the answer was on its way.
        let three = a.save(None, item("Three", "z"), 3).unwrap();
        a.rotated().unwrap();
        assert_eq!((a.unsent(), a.token()), (1, None));
        assert!(a.check_password(&pw(OTHER)) && !a.check_password(&pw(GOOD)));
        assert_eq!(a.profile.secret_key, plan.secret_key);
        let json = serde_json::to_string(a.profile()).unwrap();
        let mut a = Client::unlock(serde_json::from_str(&json).unwrap(), &pw(OTHER)).unwrap();
        assert_eq!(server.sync(&mut a).conflicts, 0);

        // The thief has the old keys and the old secret key, and gets nowhere,
        // even with the new password.
        let mut thief = stolen;
        assert!(!thief.is_current(&record));
        assert_eq!(thief.apply(server.since(thief.version())).unwrap_err(), Error::Decrypt);
        let c = SignInChallenge {
            origin: "https://v.example".into(),
            device: thief.profile.device,
            nonce: [1; 32],
        };
        let answer = thief.sign_in(&[1; 32]).unwrap();
        assert!(c.verify(record.account, &record.sign_in_key, &answer.signature).is_err());
        for password in [GOOD, OTHER] {
            assert!(Client::rejoin(b.profile.clone(), record.clone(), None, &pw(password)).is_err());
        }

        // The person has the new kit. What this device hadn't sent comes along.
        let kit = plan.secret_key.expose();
        let joining = Client::rejoin(b.profile.clone(), record.clone(), Some(kit), &pw(OTHER)).unwrap();
        assert_eq!(joining.device(), b.profile.device);
        let mut b2 = joining.finish(&summary, "token").unwrap();
        assert_eq!(server.sync(&mut b2).conflicts, 0);
        server.sync(&mut a);
        for c in [&a, &b2] {
            assert_eq!(titles(c), ["One", "Three", "Two"]);
            assert_eq!(c.get(id).unwrap().password, pw("p2"));
            assert_eq!(c.get(two).unwrap().password, pw("y"));
            assert!(c.get(three).is_some());
        }

        // A server that offers it an older vault is still caught.
        let joining = Client::rejoin(b2.profile.clone(), record, Some(kit), &pw(OTHER)).unwrap();
        let mut again = joining.finish(&summary, "token").unwrap();
        let mut old = Server::default();
        (old.version, old.manifest) = (1, b.profile.vault.manifest.clone());
        assert!(again.apply(old.since(0)).is_err());
    }

    #[test]
    fn a_change_of_keys_whose_answer_was_lost_can_be_picked_up() {
        let (mut server, mut a, _) = two_devices();
        a.save(None, item("One", "p1"), 1).unwrap();
        let plan = a.plan(&pw(GOOD), &pw(GOOD), "", false).unwrap();
        let (record, summary) = server.rotate(&mut a, &plan);
        let a = reopen(a);
        let mut a =
            Client::rejoin(a.profile, record, None, &pw(GOOD)).unwrap().finish(&summary, "t").unwrap();
        assert_eq!(server.sync(&mut a).conflicts, 0);
        assert_eq!((titles(&a), a.unsent()), (vec!["One".to_string()], 0));
    }

    #[test]
    fn says_when_a_device_it_has_not_seen_signs_in() {
        let (_, mut a, b) = two_devices();
        let device =
            |id, name: &str| Device { id, name: name.into(), signed_in: 1, last_seen: 1, current: false };
        let (me, other, thief) = (a.profile.device, b.profile.device, Uuid::new_v4());
        assert!(a.saw_devices(vec![device(me, "A"), device(other, "B")]).unwrap());
        assert!(a.new_devices().is_empty());
        assert!(!a.saw_devices(vec![device(me, "A")]).unwrap());
        assert!(a.saw_devices(vec![device(me, "A"), device(other, "B"), device(thief, "B")]).unwrap());
        // Signing out again doesn't hide it, nor does closing the program.
        let mut a = reopen(a);
        assert!(!a.saw_devices(vec![device(me, "A")]).unwrap());
        assert_eq!(a.new_devices().iter().map(|d| d.id).collect::<Vec<_>>(), [thief]);
        a.know_device(thief).unwrap();
        assert!(!a.saw_devices(vec![device(thief, "B")]).unwrap());
        assert!(a.new_devices().is_empty());
    }

    #[test]
    fn a_commit_whose_answer_was_lost_is_not_repeated() {
        let (mut server, mut a, _) = two_devices();
        a.save(None, item("One", "p"), 1).unwrap();
        let request = a.commit().unwrap().unwrap();
        assert!(server.take(request));
        let mut a = reopen(a);
        assert_eq!(server.sync(&mut a).conflicts, 0);
        assert_eq!((titles(&a), a.unsent()), (vec!["One".to_string()], 0));
    }

    #[test]
    fn a_change_made_while_sending_is_kept() {
        let (mut server, mut a, mut b) = two_devices();
        let id = a.save(None, item("One", "p1"), 1).unwrap();
        let request = a.commit().unwrap().unwrap();
        a.save(Some(id), item("One", "p2"), 2).unwrap();
        assert!(server.take(request));
        a.committed().unwrap();
        assert_eq!(a.unsent(), 1);
        assert_eq!(server.sync(&mut a).conflicts, 0);
        server.sync(&mut b);
        assert_eq!(b.get(id).unwrap().password, pw("p2"));
    }

    #[test]
    fn a_dishonest_server_is_refused_and_changes_nothing() {
        let (mut server, mut a, _) = two_devices();
        let old = server.since(0);
        let id = a.save(None, item("One", "p1"), 1).unwrap();
        server.sync(&mut a);
        let first = server.since(0);
        a.save(Some(id), item("One", "p2"), 2).unwrap();
        server.sync(&mut a);
        assert_eq!(a.apply(old).unwrap_err(), Error::Rollback);

        // One item left out, and one swapped for its older self.
        let (_, mut fresh) = (a.save(Some(id), item("One", "p3"), 3), reopen(a));
        let request = fresh.commit().unwrap().unwrap();
        assert!(server.take(request));
        let mut withheld = server.since(2);
        withheld.items.clear();
        assert_eq!(fresh.apply(withheld).unwrap_err(), Error::ManifestMismatch);
        let mut swapped = server.since(2);
        swapped.items = first.items;
        assert_eq!(fresh.apply(swapped).unwrap_err(), Error::ManifestMismatch);
        assert_eq!((fresh.get(id).unwrap().password.clone(), fresh.unsent()), (pw("p3"), 1));
        assert!(fresh.apply(server.since(2)).is_ok());
    }

    #[test]
    fn lists_what_belongs_here_first() {
        let (_, mut a, _) = two_devices();
        let mut here = item("Zed", "p");
        here.associations
            .push(obscura_core::matching::Association::website("example.com", Default::default()).unwrap());
        let id = a.save(None, here, 1).unwrap();
        let other = a.save(None, item("Alpha", "p"), 1).unwrap();
        let at = Target::web("https://www.example.com/login").unwrap();
        let rows = a.list(Some(&at), "");
        assert_eq!(rows.iter().map(|r| (r.id, r.matches)).collect::<Vec<_>>(), [(id, 2), (other, 0)]);
        assert_eq!(a.list(None, "example ZED").len(), 1);
        assert!(!a.is_for(other, &at));
        assert_eq!(a.propose(other, &at).unwrap().unwrap().display, "www.example.com");
        a.associate(other, &at, 5).unwrap();
        assert!(a.is_for(other, &at));
    }

    #[test]
    fn folders_hold_items() {
        let (mut server, mut a, mut b) = two_devices();
        let mut ids: Vec<Uuid> =
            ["Bank", "Mail", "Shop"].iter().map(|t| a.save(None, item(t, "p"), 1).unwrap()).collect();
        a.file(&ids[..2], "  Work  stuff ", 2).unwrap();
        assert_eq!(a.folders(), [("Work stuff".to_string(), 2)]);
        // The same folder, however it's typed.
        let mut it = a.get(ids[2]).unwrap().clone();
        it.folder = "WORK stuff".into();
        assert_eq!(a.folder_of(&it), "Work stuff");
        a.save(Some(ids[2]), it, 3).unwrap();
        assert_eq!(a.folders(), [("Work stuff".to_string(), 3)]);
        assert_eq!(a.list(None, "stuff bank").len(), 1);
        server.sync(&mut a);
        server.sync(&mut b);

        // Two devices make the same one at once: one folder, on both.
        a.file(&ids[..1], "shopping", 4).unwrap();
        b.file(&ids[1..2], "Shopping", 4).unwrap();
        server.sync(&mut a);
        assert_eq!(server.sync(&mut b).conflicts, 0);
        server.sync(&mut a);
        for c in [&a, &b] {
            assert_eq!(c.folders(), [("Shopping".to_string(), 2), ("Work stuff".to_string(), 1)]);
            assert_eq!(c.list(None, "").iter().filter(|r| r.folder == "Shopping").count(), 2);
        }

        // A new spelling, into another, and away; the passwords stay.
        a.rename_folder("Shopping", "SHOPPING", 5).unwrap();
        assert_eq!(a.folders()[0].0, "SHOPPING");
        a.rename_folder("shopping", "work stuff", 6).unwrap();
        assert_eq!(a.folders(), [("Work stuff".to_string(), 3)]);
        a.rename_folder("", "Nothing", 7).unwrap();
        a.rename_folder("Work stuff", "", 7).unwrap();
        assert!(a.folders().is_empty());
        assert!(ids.iter().all(|id| a.get(*id).unwrap().password == pw("p")));

        // All or none.
        ids.push(Uuid::new_v4());
        assert!(a.delete_all(&ids).is_err());
        assert_eq!(a.list(None, "").len(), 3);
        assert!(a.file(&ids, "Work", 8).is_err());
        assert!(a.folders().is_empty());

        a.delete_all(&ids[..2]).unwrap();
        server.sync(&mut a);
        assert_eq!(server.sync(&mut b).conflicts, 0);
        assert_eq!((titles(&a), titles(&b)), (vec!["Shop".to_string()], vec!["Shop".to_string()]));
    }

    #[test]
    fn lists_go_from_a_to_z() {
        let (_, mut a, _) = two_devices();
        let site = |address: &str| {
            obscura_core::matching::Association::website(address, Default::default()).unwrap()
        };
        for (title, username, address) in [
            ("zebra", "", "www.example.com"),
            ("Mango", "", "other.example.com"),
            ("", "", "one.org"),
            ("  banana", "", "two.org"),
            ("apple", "Zoe", "three.org"),
            ("Apple", "adam", "four.org"),
            ("Yak", "", "www.example.com"),
        ] {
            let mut it = item(title, "p");
            it.username = username.into();
            it.associations.push(site(address));
            a.save(None, it, 1).unwrap();
        }
        let names = |rows: Vec<Row>| rows.into_iter().map(|r| r.title + &r.username).collect::<Vec<_>>();
        assert_eq!(
            names(a.list(None, "")),
            ["Appleadam", "appleZoe", "  banana", "Mango", "", "Yak", "zebra"]
        );
        // Mango is for the same site, but that doesn't put it before the apples.
        let at = Target::web("https://www.example.com").unwrap();
        assert_eq!(
            names(a.list(Some(&at), "")),
            ["Yak", "zebra", "Appleadam", "appleZoe", "  banana", "Mango", ""]
        );
        let hinted = serde_json::to_value(hints::logins(&a.hints(), &at)).unwrap();
        assert_eq!([&hinted[0]["title"], &hinted[1]["title"]], ["Yak", "zebra"]);
    }

    #[test]
    fn the_very_address_goes_before_the_rest_of_its_site() {
        let (_, mut a, _) = two_devices();
        let mut save = |title: &str, address: &str| {
            let mut it = item(title, "p");
            it.associations
                .push(obscura_core::matching::Association::website(address, Default::default()).unwrap());
            a.save(None, it, 1).unwrap()
        };
        let (nas, wiki) = (save("NAS", "nas.example.com:5001"), save("Wiki", "wiki.example.com"));
        let here = |c: &Client, url: &str| -> Vec<Uuid> {
            let at = Target::web(url).unwrap();
            let rows = c.list(Some(&at), "");
            let found = rows.iter().filter(|r| r.matches == 2).map(|r| r.id).collect::<Vec<_>>();
            let hinted: Vec<Uuid> = serde_json::from_value::<Vec<serde_json::Value>>(
                serde_json::to_value(hints::logins(&c.hints(), &at)).unwrap(),
            )
            .unwrap()
            .iter()
            .map(|l| l["id"].as_str().unwrap().parse().unwrap())
            .collect();
            assert_eq!(hinted.len(), found.len());
            assert!(found.iter().all(|id| c.is_for(*id, &at) && hinted.contains(id)));
            found
        };
        assert_eq!(here(&a, "https://nas.example.com:5001"), [nas]);
        assert_eq!(here(&a, "https://wiki.example.com"), [wiki]);
        // Nothing for this one, so the site's will do.
        assert_eq!(here(&a, "https://blog.example.com"), [nas, wiki]);
        assert!(here(&a, "http://wiki.example.com").is_empty());

        // Using the other anyway means being asked, and it stays.
        let at = Target::web("https://wiki.example.com").unwrap();
        assert!(a.propose(nas, &at).unwrap().is_some());
        a.associate(nas, &at, 2).unwrap();
        assert_eq!(here(&a, "https://wiki.example.com"), [nas, wiki]);
        assert!(a.propose(nas, &at).unwrap().is_none());
    }

    #[test]
    fn the_profile_on_disk_shows_no_contents() {
        let (mut server, mut a, _) = two_devices();
        a.save(None, item("Findable", "hunter2"), 1).unwrap();
        a.set_token("sessiontoken");
        let unsent = serde_json::to_string(a.profile()).unwrap();
        server.sync(&mut a);
        let sent = serde_json::to_string(a.profile()).unwrap();
        for text in ["Findable", "hunter2", "sessiontoken"] {
            assert!(!unsent.contains(text) && !sent.contains(text));
        }
    }
}

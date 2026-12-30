//! The database: SQLCipher, one connection, every change in a transaction.

use anyhow::{Context, bail, ensure};
use obscura_core::{
    Uuid,
    account::AccountRecord,
    api::{CommitRequest, Device, Moved, NewVault, SealedItem, VaultContents, VaultSummary},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

const SCHEMA: i64 = 1;
const TABLES: &str = "
CREATE TABLE invites (
    code_hash BLOB PRIMARY KEY, label TEXT NOT NULL, expires INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE accounts (
    id BLOB PRIMARY KEY, label TEXT NOT NULL, record TEXT NOT NULL, created INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY,
    account BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device BLOB NOT NULL, device_name TEXT NOT NULL,
    created INTEGER NOT NULL, last_seen INTEGER NOT NULL, expires INTEGER NOT NULL,
    UNIQUE (account, device)
) STRICT, WITHOUT ROWID;
CREATE TABLE vaults (
    id BLOB PRIMARY KEY,
    account BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    wrapped_key BLOB NOT NULL, version INTEGER NOT NULL, manifest BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX vaults_account ON vaults(account);
CREATE TABLE items (
    vault BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    id BLOB NOT NULL, version INTEGER NOT NULL, sealed BLOB NOT NULL,
    PRIMARY KEY (vault, id)
) STRICT;
";

pub const SESSION_SECONDS: u64 = 14 * 24 * 3600;
const INVITE_SECONDS: u64 = 7 * 24 * 3600;
const MAX_ITEM: usize = 1024 * 1024;
const MAX_VAULTS: u64 = 50;
const BACKUPS_KEPT: usize = 14;

/// 32 bytes, as 64 hex digits.
pub struct DbKey(Zeroizing<String>);

impl DbKey {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let text = text.trim();
        ensure!(
            text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()),
            "the database key must be 64 hex digits (make one with: openssl rand -hex 32)"
        );
        Ok(Self(Zeroizing::new(text.into())))
    }

    /// SQLCipher's literal for a raw key. Only hex digits can be in it.
    fn literal(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("\"x'{}'\"", *self.0))
    }
}

/// Why a request was turned down; anything else is our fault.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    NotFound,
    /// Not the next version, or the id is taken.
    Conflict,
    BadInvite,
    Invalid(&'static str),
}

pub enum Outcome<T> {
    Done(T),
    Refused(Refusal),
}
use Outcome::{Done, Refused};

pub type Answer<T> = rusqlite::Result<Outcome<T>>;

pub struct Store {
    db: Connection,
    key: DbKey,
}

pub struct SessionRow {
    pub account: Uuid,
    pub device: Uuid,
}

pub fn hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

fn connect(path: &Path, key: &DbKey) -> anyhow::Result<Connection> {
    let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.execute_batch(&Zeroizing::new(format!("PRAGMA key = {};", *key.literal())))?;
    // Plain SQLite ignores `PRAGMA key` and would store everything unencrypted.
    let cipher: Option<String> = db.query_row("PRAGMA cipher_version", [], |r| r.get(0)).optional()?;
    ensure!(cipher.is_some(), "this build has no SQLCipher; refusing to run without encryption");
    db.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        .context("the database can't be read: wrong key, or damaged")?;
    db.execute_batch("PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;")?;
    Ok(db)
}

/// Makes the file first, readable by us alone; SQLite would use the default
/// mode, and gives its -wal and -shm files the database's.
fn create_private(path: &Path) -> anyhow::Result<()> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    Ok(())
}

fn version_of(db: &Connection) -> rusqlite::Result<i64> {
    db.query_row("PRAGMA user_version", [], |r| r.get(0))
}

fn as_sql(n: u64) -> rusqlite::Result<i64> {
    i64::try_from(n).map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))
}

impl Store {
    pub fn open(path: &Path, key: DbKey) -> anyhow::Result<Self> {
        create_private(path)?;
        let mut db = connect(path, &key)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        // Immediate, so two processes starting together don't both create it.
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match version_of(&tx)? {
            0 => {
                tx.execute_batch(TABLES)?;
                tx.pragma_update(None, "user_version", SCHEMA)?;
            }
            SCHEMA => {}
            other => bail!("the database is version {other}, from a newer Obscura than this one"),
        }
        tx.commit()?;
        Ok(Self { db, key })
    }

    fn write<T>(&mut self, f: impl FnOnce(&Transaction<'_>) -> Answer<T>) -> Answer<T> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let answer = f(&tx)?;
        if let Done(_) = answer {
            tx.commit()?;
        } // else dropped, which rolls back
        Ok(answer)
    }

    // ---- administration ----

    pub fn invite(&mut self, code: &str, label: &str, now: u64) -> rusqlite::Result<()> {
        self.db.execute("DELETE FROM invites WHERE expires <= ?", [as_sql(now)?])?;
        self.db.execute(
            "INSERT INTO invites VALUES (?, ?, ?)",
            params![hash(code), label, as_sql(now + INVITE_SECONDS)?],
        )?;
        Ok(())
    }

    /// (id, label, devices signed in, items)
    pub fn accounts(&self) -> rusqlite::Result<Vec<(Uuid, String, u64, u64)>> {
        self.db
            .prepare(
                "SELECT a.id, a.label, (SELECT count(*) FROM sessions s WHERE s.account = a.id),
                 (SELECT count(*) FROM items i JOIN vaults v ON v.id = i.vault WHERE v.account = a.id)
                 FROM accounts a ORDER BY a.created",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect()
    }

    pub fn remove_account(&mut self, id: Uuid) -> rusqlite::Result<bool> {
        Ok(self.db.execute("DELETE FROM accounts WHERE id = ?", [id])? == 1)
    }

    /// A consistent copy, encrypted with the same key, checked before it counts.
    pub fn backup_to(&self, path: &Path) -> anyhow::Result<()> {
        ensure!(!path.exists(), "{} already exists", path.display());
        let partial = path.with_extension("partial");
        if partial.exists() {
            std::fs::remove_file(&partial)?;
        }
        create_private(&partial)?;
        let name = partial.to_str().context("the backup path must be UTF-8")?;
        self.db.execute(
            &Zeroizing::new(format!("ATTACH DATABASE ? AS copy KEY {}", *self.key.literal())),
            [name],
        )?;
        let copied = self
            .db
            .query_row("SELECT sqlcipher_export('copy')", [], |_| Ok(()))
            .and_then(|()| self.db.pragma_update(Some("copy"), "user_version", version_of(&self.db)?));
        self.db.execute("DETACH DATABASE copy", [])?;
        copied?;
        verify(&partial, &self.key)?;
        std::fs::File::open(&partial)?.sync_all()?;
        std::fs::rename(&partial, path)?;
        Ok(())
    }

    /// Today's backup, unless it's there, and the oldest ones cleared.
    pub fn daily_backup(&self, dir: &Path) -> anyhow::Result<Option<PathBuf>> {
        std::fs::create_dir_all(dir)?;
        let day: String = self.db.query_row("SELECT strftime('%Y-%m-%d', 'now')", [], |r| r.get(0))?;
        let path = dir.join(format!("obscura-{day}.db"));
        if path.exists() {
            return Ok(None);
        }
        self.backup_to(&path)?;
        let mut ours: Vec<_> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| {
                n.len() == "obscura-2000-01-01.db".len() && n.starts_with("obscura-") && n.ends_with(".db")
            })
            .collect();
        ours.sort();
        for old in ours.iter().rev().skip(BACKUPS_KEPT) {
            std::fs::remove_file(dir.join(old))?;
        }
        Ok(Some(path))
    }

    // ---- accounts and sessions ----

    pub fn register(
        &mut self,
        invite: &str,
        record: &AccountRecord,
        vault: &NewVault,
        now: u64,
    ) -> Answer<()> {
        self.write(|tx| {
            let label: Option<String> = tx
                .query_row(
                    "DELETE FROM invites WHERE code_hash = ? AND expires > ? RETURNING label",
                    params![hash(invite), as_sql(now)?],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(label) = label else { return Ok(Refused(Refusal::BadInvite)) };
            let added = tx.execute(
                "INSERT INTO accounts VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
                params![record.account, label, to_json(record)?, as_sql(now)?],
            )?;
            if added == 0 {
                return Ok(Refused(Refusal::Conflict));
            }
            add_vault(tx, record.account, vault)
        })
    }

    pub fn record(&self, account: Uuid) -> rusqlite::Result<Option<AccountRecord>> {
        let json: Option<String> = self
            .db
            .query_row("SELECT record FROM accounts WHERE id = ?", [account], |r| r.get(0))
            .optional()?;
        json.map(|j| {
            serde_json::from_str(&j).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, e.into())
            })
        })
        .transpose()
    }

    /// Only over the record whose signature approved it, and with every vault: one
    /// left out would be under a key that no longer exists.
    pub fn replace_record(
        &mut self,
        old: &AccountRecord,
        new: &AccountRecord,
        vaults: &[Moved],
    ) -> Answer<()> {
        self.write(|tx| {
            let changed = tx.execute(
                "UPDATE accounts SET record = ? WHERE id = ? AND record = ?",
                params![to_json(new)?, old.account, to_json(old)?],
            )?;
            if changed == 0 {
                return Ok(Refused(Refusal::Conflict));
            }
            let mut left: HashMap<Uuid, u64> = tx
                .prepare("SELECT id, version FROM vaults WHERE account = ?")?
                .query_map([old.account], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for vault in vaults {
                let version = left.remove(&vault.id);
                if version.and_then(|v| v.checked_add(1)) != Some(vault.commit.version) {
                    return Ok(Refused(Refusal::Conflict));
                }
                if vault.wrapped_key.len() > 1024 {
                    return Ok(Refused(Refusal::Invalid("vault")));
                }
                tx.execute(
                    "UPDATE vaults SET wrapped_key = ? WHERE id = ?",
                    params![vault.wrapped_key, vault.id],
                )?;
                tx.execute("DELETE FROM items WHERE vault = ?", [vault.id])?;
                if let Refused(why) = apply(tx, vault.id, &vault.commit)? {
                    return Ok(Refused(why));
                }
            }
            if !left.is_empty() {
                return Ok(Refused(Refusal::Conflict));
            }
            tx.execute("DELETE FROM sessions WHERE account = ?", [old.account])?;
            Ok(Done(()))
        })
    }

    pub fn start_session(
        &mut self,
        token: &str,
        account: Uuid,
        device: Uuid,
        name: &str,
        now: u64,
    ) -> rusqlite::Result<u64> {
        let expires = now + SESSION_SECONDS;
        self.db.execute("DELETE FROM sessions WHERE expires <= ?", [as_sql(now)?])?;
        self.db.execute(
            "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![hash(token), account, device, name, as_sql(now)?, as_sql(now)?, as_sql(expires)?],
        )?;
        Ok(expires)
    }

    pub fn session(&self, token: &str, now: u64) -> rusqlite::Result<Option<SessionRow>> {
        let token = hash(token);
        let row = self
            .db
            .query_row(
                "SELECT account, device, last_seen FROM sessions WHERE token_hash = ? AND expires > ?",
                params![token, as_sql(now)?],
                |r| Ok((SessionRow { account: r.get(0)?, device: r.get(1)? }, r.get::<_, u64>(2)?)),
            )
            .optional()?;
        let Some((row, seen)) = row else { return Ok(None) };
        // To the nearest hour: not worth a disk write on every request.
        if now.saturating_sub(seen) > 3600 {
            self.db.execute(
                "UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
                params![as_sql(now)?, token],
            )?;
        }
        Ok(Some(row))
    }

    pub fn devices(&self, by: &SessionRow, now: u64) -> rusqlite::Result<Vec<Device>> {
        self.db
            .prepare(
                "SELECT device, device_name, created, last_seen FROM sessions
                 WHERE account = ? AND expires > ? ORDER BY last_seen DESC",
            )?
            .query_map(params![by.account, as_sql(now)?], |r| {
                let id = r.get(0)?;
                Ok(Device {
                    id,
                    name: r.get(1)?,
                    signed_in: r.get(2)?,
                    last_seen: r.get(3)?,
                    current: id == by.device,
                })
            })?
            .collect()
    }

    pub fn sign_out(&mut self, account: Uuid, device: Uuid) -> Answer<()> {
        let n = self
            .db
            .execute("DELETE FROM sessions WHERE account = ? AND device = ?", params![account, device])?;
        Ok(if n == 0 { Refused(Refusal::NotFound) } else { Done(()) })
    }

    // ---- vaults ----

    pub fn vaults(&self, account: Uuid) -> rusqlite::Result<Vec<VaultSummary>> {
        self.db
            .prepare("SELECT id, wrapped_key, version FROM vaults WHERE account = ?")?
            .query_map([account], |r| {
                Ok(VaultSummary { id: r.get(0)?, wrapped_key: r.get(1)?, version: r.get(2)? })
            })?
            .collect()
    }

    pub fn add_vault(&mut self, account: Uuid, vault: &NewVault) -> Answer<()> {
        self.write(|tx| add_vault(tx, account, vault))
    }

    pub fn contents(&self, account: Uuid, vault: Uuid, since: u64) -> Answer<VaultContents> {
        // One snapshot, so another process can't commit between the two reads.
        let tx = self.db.unchecked_transaction()?;
        let head = tx
            .query_row(
                "SELECT version, manifest FROM vaults WHERE id = ? AND account = ?",
                params![vault, account],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((version, manifest)) = head else { return Ok(Refused(Refusal::NotFound)) };
        let items = tx
            .prepare("SELECT id, sealed FROM items WHERE vault = ? AND version > ?")?
            .query_map(params![vault, i64::try_from(since).unwrap_or(i64::MAX)], |r| {
                Ok(SealedItem { id: r.get(0)?, sealed: r.get(1)? })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Done(VaultContents { version, manifest, items }))
    }

    pub fn commit(&mut self, account: Uuid, vault: Uuid, commit: &CommitRequest) -> Answer<()> {
        self.write(|tx| {
            let version: Option<u64> = tx
                .query_row(
                    "SELECT version FROM vaults WHERE id = ? AND account = ?",
                    params![vault, account],
                    |r| r.get(0),
                )
                .optional()?;
            match version {
                None => Ok(Refused(Refusal::NotFound)),
                Some(v) if v.checked_add(1) != Some(commit.version) => Ok(Refused(Refusal::Conflict)),
                Some(_) => apply(tx, vault, commit),
            }
        })
    }
}

fn to_json(record: &AccountRecord) -> rusqlite::Result<String> {
    serde_json::to_string(record).map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))
}

fn add_vault(tx: &Transaction<'_>, account: Uuid, vault: &NewVault) -> Answer<()> {
    if vault.first.version != 1 || vault.wrapped_key.len() > 1024 {
        return Ok(Refused(Refusal::Invalid("vault")));
    }
    let count: u64 =
        tx.query_row("SELECT count(*) FROM vaults WHERE account = ?", [account], |r| r.get(0))?;
    if count >= MAX_VAULTS {
        return Ok(Refused(Refusal::Invalid("too many vaults")));
    }
    let added = tx.execute(
        "INSERT INTO vaults VALUES (?, ?, ?, 0, x'') ON CONFLICT DO NOTHING",
        params![vault.id, account, vault.wrapped_key],
    )?;
    if added == 0 {
        return Ok(Refused(Refusal::Conflict));
    }
    apply(tx, vault.id, &vault.first)
}

/// The caller has checked that this is the next version.
fn apply(tx: &Transaction<'_>, vault: Uuid, commit: &CommitRequest) -> Answer<()> {
    if commit.manifest.is_empty() || commit.items.iter().any(|i| i.sealed.len() > MAX_ITEM) {
        return Ok(Refused(Refusal::Invalid("commit")));
    }
    let version = as_sql(commit.version)?;
    tx.execute(
        "UPDATE vaults SET version = ?, manifest = ? WHERE id = ?",
        params![version, commit.manifest, vault],
    )?;
    let mut delete = tx.prepare("DELETE FROM items WHERE vault = ? AND id = ?")?;
    for id in &commit.deleted {
        delete.execute(params![vault, id])?;
    }
    let mut put =
        tx.prepare("INSERT OR REPLACE INTO items (vault, id, version, sealed) VALUES (?, ?, ?, ?)")?;
    for item in &commit.items {
        put.execute(params![vault, item.id, version, item.sealed])?;
    }
    Ok(Done(()))
}

/// Opens a backup and checks all of it: every page's HMAC, then SQLite's own checks.
pub fn verify(path: &Path, key: &DbKey) -> anyhow::Result<u64> {
    ensure!(path.exists(), "{} does not exist", path.display());
    let db = connect(path, key)?;
    let mut bad = db.prepare("PRAGMA cipher_integrity_check")?;
    ensure!(!bad.exists([])?, "{} is damaged", path.display());
    let check: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    ensure!(check == "ok", "{} is damaged: {check}", path.display());
    ensure!(version_of(&db)? == SCHEMA, "{} is not a backup from this version", path.display());
    Ok(db.query_row("SELECT count(*) FROM items", [], |r| r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The crates bundle more than one SQLCipher back end.
    #[test]
    fn the_cipher_is_openssl_aes_256() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("o.db"), DbKey::parse(&"ab".repeat(32)).unwrap()).unwrap();
        let ask = |q: &str| store.db.query_row(q, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(ask("PRAGMA cipher_provider"), "openssl");
        assert!(ask("PRAGMA cipher_provider_version").starts_with("OpenSSL "));
        assert_eq!(ask("PRAGMA cipher"), "AES-256-CBC");
    }
}

# Security design

What Obscura protects, how, and where it does not. Items marked *planned* are
decided but not built.

## Who we defend against

| Attacker | Outcome we want |
| --- | --- |
| Steals the server's disk, database or a backup | Learns no vault contents, and cannot guess the master password offline |
| Controls the server while clients use it | Cannot read or alter items, or roll a vault back for a device that has seen it. Can delete data or refuse service |
| Sits on the network | Learns nothing beyond traffic size and timing |
| Runs a phishing site or a lookalike app | Is never filled automatically, and is warned about if the person tries to add it |
| Steals a locked device | Needs its hardware-protected key, then the master password or biometrics (*planned*) |

Not defended against: malware on an unlocked device, a malicious browser or
operating system, a compromised Obscura release, or someone who has both the
master password and the secret key.

## Keys

```
master password --NFKD, Argon2id(salt)--> 32 bytes --+
                                                     +--HKDF-SHA256(account id)--> unlock key
secret key (128 random bits) ------------------------+                         `-> sign-in key (Ed25519)

unlock key --wraps--> account key --wraps--> vault key --encrypts--> items and manifest
```

- **Secret key.** Made on the first device and never sent to the server. A stolen
  database gives nothing to test password guesses against without it. It is
  printed in the emergency kit with a checksum.
- **Argon2id** uses 64 MiB, 3 passes and 4 lanes (RFC 9106's second recommended
  setting). The server stores the settings but is not trusted with them: clients
  refuse weaker or absurdly expensive ones, and they are authenticated by the
  wrapped account key.
- **Signing in** answers a one-time challenge with an Ed25519 signature. The
  server holds only the public key. The signature covers the address the client
  dialled, the device, the account and the nonce, so it cannot be relayed.
- **Recovery** is the emergency kit. There is no reset: a server able to restore
  access would be a server able to take it.

## Encryption

Envelopes are `version (1) | nonce (24) | XChaCha20-Poly1305 output`, with random
nonces. The associated data length-prefixes the purpose and the identifiers
(account, vault, item, revision), so a ciphertext does not decrypt anywhere but
where it was written. Plaintext is padded to a multiple of 256 bytes.

## Keeping the server honest

Each change to a vault writes a new encrypted *manifest*, listing every item's
revision and the SHA-256 of its ciphertext, with a version number and the hash of
the manifest before it. The server must accept a commit only if it follows the
version it holds.

A client opens an item only if it matches the manifest, and accepts a manifest
only if it follows the last one that device accepted. This catches replaced,
dropped, swapped or reverted items, and whole-vault rollback.

Limits:

- A **new device** has no history, so it can be given an old but genuine vault.
- If the manifest is **two or more versions** ahead, the client cannot see the
  links between, so a fork made with another of the person's devices could go
  unnoticed. Every item in it is still genuine.
- After a **password change**, the server could replay the old account record.
  Someone holding the old password *and* the secret key could then unlock it.
  Changing the password does not re-encrypt existing vaults (*planned*: rotate
  keys when a device is lost).

## Matching sites and apps

- Websites match on the registrable domain, from the public suffix list with
  private suffixes, or on one exact host and port.
- An https login is never filled on http unless it was saved for http.
- Android apps match on package name **and** signing certificate; iOS apps on
  bundle id and team id. If the signer is unknown, the person must confirm.
- Choosing a login on a site or app it doesn't cover offers to add it. The offer
  shows the real host in punycode, covers only that host, and warns when it
  resembles one already on the record, or when an app has the right name but a
  different signer.

## Passkeys

ES256, with `none` attestation. Private keys sync inside the encrypted item, so
passkeys are flagged as backed up and the use counter stays 0. In a browser the
extension stands in for the browser's own check, so it must call `check_rp_id`
with the origin from the browser, never one supplied by the page. Clients must
verify the person before every use.

## One-time codes

Keeping TOTP secrets beside passwords means one unlocked vault yields both
factors. It still protects against leaked, reused or phished passwords, but not
against someone in the vault. Keep codes for the most important accounts (email,
and Obscura's own backups) elsewhere, or use a hardware key.

Replacing the account record (a password change) needs a signature from the
current sign-in key over the new record, not just a session, and ends every
session.

## Server

The API is described in `crates/obscura-core/src/api.rs`.

- **Sign-in.** Challenges work once, for the account and device they were made
  for, within two minutes. Sessions last 14 days; only a hash of the token is
  stored. Signing a device out takes effect at once.
- **Commits** are applied completely or not at all, and only as the next version.
- **At rest** the whole database is encrypted with SQLCipher (AES-256, a MAC on
  every page), because account labels, device names, times and sizes are outside
  the clients' encryption. The key is a file given to the container. The server
  refuses to start if encryption is missing or the key is wrong.
- **Strangers** can only register with an invitation, ask for a challenge, sign
  in, or fetch an account record by its random id. Those four are limited to a
  burst of 30 and then one every two seconds for each address. X-Real-IP is
  believed only when the server is told it is behind a proxy.
- **The container** has no shell, and is meant to run unprivileged, read-only and
  without capabilities (`compose.example.yml`).

Run it on a LAN or VPN rather than the internet if you can.

Limits:

- Someone who controls the *running* server has the database key and sees the
  metadata above, and which device syncs what and when. Not vault contents.
- Whoever has an account id can fetch its record. Without the secret key it does
  not help them guess the password.
- An account's owner can store any amount: invite people you trust.

### Backups

The server writes an encrypted copy daily, verifies it, and keeps 14. Copy those,
not the live database: it can be caught mid-write, and tools that recognise
SQLite by its header will not recognise this one. Keep the database key somewhere
else; a backup is useless without it. To restore, stop the server, put a backup in
place of `obscura.db`, delete `obscura.db-wal` and `obscura.db-shm`, and start it.
Devices that had seen newer versions will report a rollback, which is accurate.
Deleted items stay in old backups, still encrypted.

## Web client (*planned*)

The weakest client: whoever controls the server controls the code the browser
runs, and so could capture the master password. The extensions and apps do not
have this problem. The web client will be possible to turn off.

## Dependencies and review

No cryptographic primitive is written here; they come from RustCrypto and
dalek. Our crates forbid `unsafe`. CI checks dependencies for advisories and
licences. **The protocol and its implementation have had no independent review.**

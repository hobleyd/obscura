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

## Server requirements (*planned*)

- Verifies sign-in challenges once each, and rate-limits by address and account.
  It must be safe facing the internet directly, without a filtering proxy.
- Applies a commit completely or not at all.
- Encrypts its database at rest as well, since account and device names, times
  and sizes are not covered by the clients' encryption.
- Runs unprivileged, with a read-only root filesystem and no capabilities.
- Registration is closed by default, by invitation only.

## Web client (*planned*)

The weakest client: whoever controls the server controls the code the browser
runs, and so could capture the master password. The extensions and apps do not
have this problem. The web client will be possible to turn off.

## Dependencies and review

No cryptographic primitive is written here; they come from RustCrypto and
dalek. Our crates forbid `unsafe`. CI checks dependencies for advisories and
licences. **The protocol and its implementation have had no independent review.**

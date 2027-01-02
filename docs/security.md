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
| Steals a locked device | On a phone, needs its hardware-protected keychain, then biometrics or the master password. In a browser, the master password (see the limits below) |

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
- **A new master password** must take about 10^13 guesses or more (zxcvbn), have
  at least 12 characters, and not be in Have I Been Pwned's list of leaked ones.
  Only the first 5 of the 40 digits of its SHA-1 are sent there, with padding
  asked for, so that service learns an address and that someone chose a password,
  not which. If it can't be asked, the password isn't accepted. It is the only
  outside service the core asks for, and is used only when a password is chosen.
- **Recovery** is the emergency kit. There is no reset: a server able to restore
  access would be a server able to take it.

### Changing the keys

Changing the master password and shutting out a device are the same operation.
It makes a new salt, sign-in key, account key and vault key, encrypts every item
again, and optionally makes a new secret key. An old device's keys then open
nothing written afterwards, and can't sign in.

- **All or nothing.** The server swaps the account record and every vault in one
  transaction, and ends all sessions. The current sign-in key signs the new
  record and a digest of the new vaults, over a fresh challenge, so a stolen
  session is not enough. A vault left out or out of date refuses the whole change.
- **A new secret key** means a new emergency kit. It is shown, and the person has
  to say they've saved it, before anything is sent: the answer could be lost.
- **The other devices** find that they can't sign in and that the account record
  has changed, and ask for the master password, and the new secret key if there
  is one. The new manifest follows the last one the device accepted, so a
  rollback is still caught. It also carries the old vault keys, sealed under the
  new one (the last 20), so that changes a device hadn't sent can be brought along.
- **There is no "sign out" for another device.** One that has the keys could sign
  straight back in, so only new keys shut it out.

What this can't do: a device that was shut out keeps the copy it had, and so does
a server that kept old backups. If a stolen device may have been unlocked, change
the passwords themselves on the sites that matter.

### New devices

After each sync a client fetches the list of signed-in devices and shows any that
it hasn't seen until the person says it's theirs or shuts it out. The server makes
this list, so a dishonest one can leave a device out. It can't add a device that
reads anything.

## Encryption

Envelopes are `version (1) | nonce (24) | XChaCha20-Poly1305 output`, with random
nonces. The associated data length-prefixes the purpose and the identifiers
(account, vault, item, revision), so a ciphertext does not decrypt anywhere but
where it was written. Folder names are part of the items in them, so the server
sees neither the names nor which items share one. Plaintext is padded to a multiple of 256 bytes.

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
- After a **change of keys**, the server could offer a new device the old account
  record and vault. Someone holding the old password *and* the old secret key
  could then read the vault as it was. Devices that have seen the new one refuse.

## Matching sites and apps

- Websites match on the registrable domain, from the public suffix list with
  private suffixes, or on one exact host and port.
- **The exact address goes first.** If any item is saved for this very host and
  port, only those belong here; the rest of the site's logins are offered only
  where there is none. Choosing another one asks first, as below.
- An https login is never filled on http. One saved for http is filled there only
  on its exact host and port. Imported http addresses with a public domain name
  become https; local names and IP addresses stay as they are.
- Android apps match on package name **and** signing certificate; iOS apps on
  bundle id and team id. If the signer is unknown, the person must confirm.
- Choosing a login on a site or app it doesn't cover offers to add it. The offer
  shows the real host in punycode, covers only that host, and warns when it
  resembles one already on the record, or when an app has the right name but a
  different signer.

## New passwords

Made by the core on every client, from the system's random numbers, each
character or word drawn evenly and on its own.

- **Passwords** have 8 to 128 characters, 20 unless changed: letters and digits
  that don't look alike, and whichever special characters the person allows, with
  at least one of each kind. One that lacks a kind is thrown away whole.
- **Pass phrases** have 4 to 12 words, 5 unless changed, from the EFF's long list
  less its four words with hyphens: 12.9 bits a word, so 64 for five. What goes
  between them adds nothing.
- **The settings** are for all the person's devices. They're a record in the vault,
  encrypted like any item, whose id every device works out from the vault's. No
  list shows it. If two devices change it at once, the later choice is kept, by
  their clocks. The server can tell which record it is, but not what it says.

## Passkeys

ES256, with `none` attestation. Private keys sync inside the encrypted item, so
passkeys are flagged as backed up and the use counter stays 0. In a browser the
extension stands in for the browser's own check, so it must call `check_rp_id`
with the origin from the browser, never one supplied by the page. Clients must
verify the person before every use.

A site can fail to save a passkey after it was made, so making another for the
same account keeps the last three it replaces, marked as older and offered after
the new one.

## One-time codes

Keeping TOTP secrets beside passwords means one unlocked vault yields both
factors. It still protects against leaked, reused or phished passwords, but not
against someone in the vault. Keep codes for the most important accounts (email,
and Obscura's own backups) elsewhere, or use a hardware key.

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
  burst of 30 and then one every two seconds for each address, and to requests of
  16 KiB. X-Real-IP is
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

## Browser extensions

One codebase for Firefox, Chrome and Edge: plain JavaScript with no packages,
around the Rust core built as WebAssembly. `extension/tests/flow.py` checks what
follows in each browser.

- **Who is trusted.** Only the background script holds keys or talks to the
  server and Have I Been Pwned. It takes commands from the extension's own pages alone; a content
  script can only pass on a passkey request, or ask for a new password. Nothing is `web_accessible`, the
  content security policy allows no outside code, and no page parses HTML.
- **No button that fills logins inside web pages**, where a site could disguise or cover it.
  Filling starts from the toolbar or a shortcut.
- **The icon in password boxes** only makes new passwords; it can't fill a saved
  one. It shows while the vault is unlocked and has no password for the site, which
  the browser names, in the page itself or frames of the same site. What's
  offered is drawn where the page can't read it, and a page's own clicks on it do
  nothing. Choosing one saves it first and then types it, so a password is never
  on a site but not in the vault.
  - A page can tell that the icon is there: that the person uses Obscura, that
    it's unlocked and that it has no password for this site.
  - A page that tricks someone into choosing one, or that has broken out into the
    extension's side of its process, can add one login for its own site where there is
    none, and change that one until the browser closes or the vault locks. It can't
    read or change any other.
- **What is filled.** Each frame gets a login, and the current one-time code if
  it asks for one, only if its own origin matches the item, so a site gets
  nothing by being embedded, or by embedding. Invisible boxes and those marked
  for a new password are skipped. On another site the person is shown its exact
  name first, and the approval covers that origin only: if the page moves on
  meanwhile, nothing is filled or added.
- **The browser's own sign-in box.** When a server asks for a login itself (HTTP
  authentication), the extension offers one in its own window first. It offers
  only logins that belong to that origin by the rules above, checks again when one is
  chosen, and sends nothing unchosen: any page of a site can ask. It stays out
  of proxies' requests and of what one site puts in another's pages. It says when
  the site is unencrypted, and when it refused the login; a refused login isn't
  sent again unasked. This needs the `webRequest` and `webRequestAuthProvider`
  permissions; nothing else about requests is read or kept.
- **Passkeys.** `page.js` replaces `navigator.credentials` among the page's own
  scripts, so it is treated as part of the page: the origin always comes from
  the browser. Requests from a frame of another site, or a page nobody has
  touched, are left to the browser. Approval is in a separate window whose
  buttons don't work for its first moments, so it can't catch a stray click.
  "User verified" is claimed only within five minutes of typing the master
  password, and a site that requires it gets a password prompt otherwise.
- **While unlocked**, the keys are in `storage.session`: in memory only, closed
  to content scripts, and needed because browsers unload idle extensions. It
  locks after 15 minutes unused (configurable), when the screen locks, when the
  browser closes, and 14 days after the password was last typed. The times are
  also checked on use, since timers don't run while a computer sleeps.
- **A change of keys** waiting for its kit to be printed is in `storage.session`
  too, until it's used or the extension locks.
- **On disk** is the sealed vault, the server address, the session token and the
  secret key. The secret key isn't encrypted, as there's nothing to encrypt it
  with: someone who copies the browser profile still has to guess the master
  password, at Argon2id's price. Use disk encryption and a strong password. In
  Firefox a content script could read this too, though web pages can't.
- **Not done:** the clipboard isn't cleared after copying, and the lack of
  biometric unlock means typing the master password more often.

## iPhone app

SwiftUI around the same Rust core. The AutoFill extension is a separate process
that iOS starts for each request; both open the same encrypted file.

- **In the keychain**, for this device only and never in a backup: the secret
  key, readable while the phone is unlocked; and the unlocked keys, readable
  only after Face ID or Touch ID with the faces or fingers enrolled when they
  were stored. Enrolling another makes them unreadable for good.
- **The master password** is needed again after a restart, 14 days after it was
  last typed, or if the clock is changed. The app enforces that, not the
  hardware: the keychain doesn't offer such a rule.
- **On disk** is the sealed vault, with iOS's complete file protection and left
  out of backups. It holds no secret key.
- **Every AutoFill request** needs Face ID or the master password, so passkeys
  always say "user verified", truthfully. Nothing is given in the background.
- **Where it's being filled** comes from iOS: an address, or an App ID with the
  developer's team. iOS checks passkey sites itself. Choosing a login for
  somewhere it isn't saved for shows the exact name first, as in the browser.
- **Suggestions above the keyboard** need iOS to hold a list of usernames, sites
  and passkey ids (never passwords or codes). It exists only while AutoFill is
  on. iOS decides which to suggest, by domain, so a suggestion can appear on
  another host of the same site even if the login is for one exact address, and
  one saved for https can appear on an http page. The app isn't told which page
  it's for, so it can't refuse. Logins for addresses with a port aren't
  suggested; choose them from Obscura's list, which does check the address.
- **The app locks** 20 seconds after it's left, hides its contents in the app
  switcher, and puts copied secrets on this phone's clipboard only, for a minute.

## Mac app

The iPhone app's code in a native window, with its own AutoFill extension, which
fills in Safari and other apps that ask macOS for passwords. All of the above
holds, with Touch ID for Face ID, except:

- **On disk**, the sealed vault isn't under file protection, which macOS doesn't
  have: FileVault is what protects it from someone with the Mac switched off. It
  stays out of Time Machine. It and the keychain items are in groups that macOS
  opens only to apps signed by the same developer team.
- **The app locks** when the Mac sleeps, its screen locks or someone else uses
  it, and after 5 minutes without being used. Closing the window quits it. Anyone
  at the Mac before then can read everything, so lock the screen when leaving.
- **Copied secrets** stay off Universal Clipboard, are marked for clipboard
  managers to ignore, and are cleared after a minute or on quitting, unless
  something else was copied since. Until then any app on the Mac can read them.
- **Other programs** running as the same person are kept out by the app's
  sandbox, hardened runtime and signature, but one that can record the screen or
  the keyboard sees what the person does.
- **The Safari extension** is only the icon that makes new passwords, as in the
  other browsers: AutoFill does the filling, and its own windows are macOS's. It
  never has the vault, a key to it or a login from it. It passes on which site is
  asking, and the app decides, makes and saves.
  - They talk over a socket in a folder that macOS keeps for the two of them. Each
    message carries an HMAC-SHA-256 under a key that the app makes each time it
    starts and macOS gives only to the two of them, and an answer repeats its
    question's random number. So another program can't ask, or answer.
  - Neither that folder nor that key's place in the keychain is the vault's, and
    the extension can't open the vault's.
  - While the app is locked or closed, it can't tell whether a site has a login.
    The icon then shows only in boxes for a new password, and pressing it opens
    the app to unlock. So a page that shows such a box can tell that Obscura is
    installed.
  - A page that broke out into the extension's side of its process could do what
    it could in the other browsers, and bring the app forward.
- **The tests** use a build without the keychain or AutoFill, which keeps the
  secret key in memory. It's made only by `scripts/test-mac.sh`.

## Android app

Compose around the same Rust core. The app, its autofill service and its
credential provider share one process and one copy of the vault.

- **On disk**, in a folder Android never backs up: the sealed vault; the secret
  key and the suggestions below, each under a hardware key usable only while the
  phone is unlocked; and the unlocked keys, under one that needs a fingerprint or
  face (Android's strong class) for each use. Enrolling another destroys it.
- **The master password** is needed again after a restart, 14 days after it was
  last typed, or if the clock is changed. As on the iPhone, the app enforces that.
- **Every request** from another app needs a finger, a face or the master
  password, even with the app unlocked, so "user verified" is true.
- **Suggestions** are made while the vault is locked, from a list of usernames,
  sites, apps and passkey ids, never passwords or codes. Android and the keyboard
  see the ones for the form or site being filled.
- **Which page** is taken from a browser's word only if it's on Google's list of
  browsers, trimmed to those people use (`browsers.json`), and signed by the
  right developer. In any other app, whatever page it claims to show, logins are
  for the app: its package and its signer. Fields in a frame from another site
  are left alone. Autofill doesn't report ports, so a login saved for one isn't
  suggested, and choosing it offers to add the address without the port.
- **Passkeys in apps**: Android doesn't check that an app may use a site's
  passkeys. Obscura does, by reading the site's `/.well-known/assetlinks.json`,
  and refuses if it doesn't name the app and its signer. The site and network
  learn that someone here is signing in, as they're about to anyway.
- **The app locks** 5 seconds after it's left, or 2 minutes while choosing a file
  to import. Android may freeze it before then, leaving the keys in memory until
  it's opened, which locks it, or stopped. It hides itself from screenshots and
  recent apps, and other apps can't draw over it.
- **The clipboard** is cleared a minute after copying only if Android lets the app
  run that long. Copies are marked sensitive, which hides them from previews.
- Certificate authorities the person has installed are accepted, for home
  servers that have their own. The vault is sealed before it's sent.

## Web app

The weakest client: whoever controls the server controls the code the browser
runs, and so could capture the master password. The extensions and apps do not
have this problem. Use it when they can't be used, and turn it off by setting
`OBSCURA_WEB_DIR` to nothing if you'd rather not have it. `web/test.py` checks
what follows.

- It is the extension's own screens and vault code, without filling or passkeys.
- It talks to the server it came from, and to Have I Been Pwned when a master
  password is chosen. The content security policy allows
  the server's own files and the check of new master passwords, no framing and no HTML made from strings. That
  limits mistakes in the app; it does nothing against a dishonest server.
- The unlocked keys are held only by the open page: reloading, closing or
  leaving it unused for 15 minutes (configurable) locks it.
- By default nothing is kept, and each visit needs the emergency kit's details.
  If the person says the computer is theirs, the sealed vault and the secret key
  stay in the browser's storage, with the same limits as for the extensions, and
  a service worker keeps the app's files so it opens without the server.
- One tab at a time, as two would undo each other's changes.

## Dependencies and review

No cryptographic primitive is written here; they come from RustCrypto and
dalek. Our crates forbid `unsafe`. CI checks dependencies for advisories and
licences. **The protocol and its implementation have had no independent review.**

# Obscura

A self-hosted password manager for passwords, one-time codes and passkeys.
Everything is encrypted on your devices; the server only ever holds ciphertext.

> **Not ready to use.** The server and browser extensions work, but are new;
> the phone apps don't exist yet. Nobody independent has reviewed it. Keep your current password manager.

## Status

| Part | State |
| --- | --- |
| Core: encryption, vault format, site and app matching, TOTP, passkeys | written and tested, unreviewed |
| Importers: Bitwarden, 2FAS | written, not yet tried on real exports |
| Server (Docker) | written and tested, unreviewed |
| Extensions: Firefox, Chrome, Edge | written and tested, unreviewed; not in the stores |
| Web client | next |
| iOS, macOS and Safari | planned |
| Android | planned |
| Sharing between family members | planned |

## Layout

- `crates/obscura-core`: everything clients must agree on. Builds for Linux, iOS, Android and WebAssembly.
- `crates/obscura-import`: reads exports on the device, including password-protected ones.
- `crates/obscura-client`: a signed-in device: its saved copy, unsent changes and syncing. `crates/obscura-wasm` offers it to browsers.
- `extension`: the browser extensions.
- `crates/obscura-server`: the server. `compose.example.yml` shows how to run it.
- [`docs/security.md`](docs/security.md): the threat model, the design and its known limits. Read this first.

## Building

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
docker build -t obscura . && ./scripts/test-image.sh obscura
```

## Browser extensions

```bash
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.131
./scripts/build-extension.sh
```

- **Firefox** 140 or later: open `about:debugging#/runtime/this-firefox`, choose
  "Load Temporary Add-on" and pick `target/extension/firefox/manifest.json`. It
  goes when Firefox closes, taking its data with it: a permanent install has to
  be signed by Mozilla.
- **Chrome** and **Edge** 140 or later: open `chrome://extensions` or
  `edge://extensions`, turn on developer mode, choose "Load unpacked" and pick
  `target/extension/chrome` or `target/extension/edge`. It stays.

On the server, `obscura-server invite <name>` makes the invitation a new account
needs. To test in a real browser: `cargo build -p obscura-server`, then
`extension/tests/flow.py firefox` (or `chrome`, `edge`).

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting (the repository's Security
tab), not a public issue.

## Licence

GPL-3.0-only.

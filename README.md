# Obscura

A self-hosted password manager for passwords, one-time codes and passkeys.
Everything is encrypted on your devices; the server only ever holds ciphertext.

> **Not ready to use.** The core library and server exist; the apps do not yet.
> Nobody independent has reviewed it. Keep your current password manager.

## Status

| Part | State |
| --- | --- |
| Core: encryption, vault format, site and app matching, TOTP, passkeys | written and tested, unreviewed |
| Importers: Bitwarden, 2FAS | written, not yet tried on real exports |
| Server (Docker) | written and tested, unreviewed; no client uses it yet |
| Extensions: Chrome, Edge, Firefox; web client | next |
| iOS, macOS and Safari | planned |
| Android | planned |
| Sharing between family members | planned |

## Layout

- `crates/obscura-core`: everything clients must agree on. Builds for Linux, iOS, Android and WebAssembly.
- `crates/obscura-import`: reads exports on the device, including password-protected ones.
- `crates/obscura-server`: the server. `compose.example.yml` shows how to run it.
- [`docs/security.md`](docs/security.md): the threat model, the design and its known limits. Read this first.

## Building

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
docker build -t obscura . && ./scripts/test-image.sh obscura
```

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting (the repository's Security
tab), not a public issue.

## Licence

GPL-3.0-only.

# Obscura

Zero-knowledge password manager. `docs/security.md` is the specification: change
it in the same commit as any change to keys, formats, matching or trust.

- The server is hostile in our model. Never trust a value it returns; never send
  it plaintext, the master password or the secret key.
- No home-made cryptographic primitives, and no `unsafe` in the core crates.
- Secrets go in `Key`, `SecretString` or `Zeroizing`, never in errors or logs.
- This repository is public: no hostnames, addresses or credentials from any
  real deployment, and no real exports as fixtures.
- Before committing: `cargo fmt --all --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, `cargo test --workspace`, `cargo deny check`.

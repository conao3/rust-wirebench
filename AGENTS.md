# AGENTS.md

Development and release conventions for `conao3/rust-wirebench`.

## Workspace Structure

- `crates/wirebench-unkernel`: Patched `unkernel-rs` runtime with `NetDeviceFactory` and `RamSnapshot::restore_with_config`.
- `crates/wirebench`: Core Rust testing library (`Lab`, `Cable`, `NatTable`, `GuestBinary`, `GuestProcess`).
- `crates/cargo-wirebench`: Cargo subcommand (`cargo wirebench doctor | cache | test`).
- `examples/reconnecting-app`: Unmodified Tokio TCP client/server compiled to `aarch64-unknown-linux-musl` for E2E tests.

## Local Checks

```bash
cargo fmt --all -- --check
cargo clippy -p wirebench -p cargo-wirebench --all-targets -- -D warnings
cargo test --release --workspace -- --test-threads=1
cargo publish --workspace --locked --dry-run
```

## Release

Releases are triggered exclusively via GitHub Actions `workflow_dispatch` (`.github/workflows/release.yml`, OIDC Trusted Publishing to crates.io + GitHub Release with prebuilt binaries):

```bash
gh workflow list --repo conao3/rust-wirebench
gh workflow view release.yml --repo conao3/rust-wirebench --yaml | sed -n '1,80p'
gh workflow run release.yml --repo conao3/rust-wirebench --ref main -f version_bump=patch
```

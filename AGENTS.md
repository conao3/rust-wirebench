# AGENTS.md

Development and release conventions for `conao3/rust-wirebench`.

## Environment

- `rust-toolchain.toml` pins Rust `1.100.1` (`rustfmt`, `clippy`). Guest binary compilation requires the `aarch64-unknown-linux-musl` target.
- On Nix hosts without a global Rust toolchain or cross-linker on `PATH`, run commands inside `nix develop --no-write-lock-file`.

## Workspace Structure

- `crates/wirebench`: Core Rust testing library (`Lab`, `Cable`, `NatTable`, `GuestBinary`, `GuestProcess`).
- `crates/cargo-wirebench`: Cargo subcommand (`cargo wirebench doctor | cache | test`).
- `examples/reconnecting-app`: Standalone Cargo workspace (`[workspace]` with its own `Cargo.lock`, `exclude`d from the root `Cargo.toml`) providing unmodified Tokio TCP client/server binaries compiled to `aarch64-unknown-linux-musl` for E2E tests. Run `cargo fmt`, `cargo clippy`, and `cargo update` against `--manifest-path examples/reconnecting-app/Cargo.toml` separately.

## Local Checks

```bash
gh actions-lock --verify
cargo fmt --all -- --check
cargo fmt --manifest-path examples/reconnecting-app/Cargo.toml -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --manifest-path examples/reconnecting-app/Cargo.toml --target aarch64-unknown-linux-musl --all-targets -- -D warnings
cargo test --locked --workspace --lib --bins
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --locked --release --workspace -- --test-threads=1
cargo publish --workspace --locked --dry-run
```

## Snapshot Schema Maintenance

Whenever `unkernel-rs` is updated in `Cargo.toml` (`[workspace.dependencies]`) or base guest boot preparation changes, bump `SNAPSHOT_SCHEMA` in `crates/wirebench/src/snapshot.rs` in the same commit so cached `.ukram` files never collide across runtime ABIs.

## Release

Releases are triggered exclusively via GitHub Actions `workflow_dispatch` (`.github/workflows/release.yml`, OIDC Trusted Publishing to crates.io + GitHub Release with prebuilt binaries):

```bash
gh workflow list --repo conao3/rust-wirebench
gh workflow view release.yml --repo conao3/rust-wirebench --yaml | sed -n '1,80p'
gh workflow run release.yml --repo conao3/rust-wirebench --ref main -f version_bump=patch
```

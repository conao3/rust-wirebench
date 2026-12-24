# AGENTS.md

Development and release conventions for `conao3/rust-wirebench`.

## Environment

- `rust-toolchain.toml` pins Rust `1.100.1` (`rustfmt`, `clippy`). Guest binary compilation requires the `aarch64-unknown-linux-musl` target.
- On Nix hosts without a global Rust toolchain or cross-linker on `PATH`, run commands inside `nix develop`. `flake.lock` is committed; refresh it with `nix flake update`.
- `nix build --no-link` builds `cargo-wirebench`, `nix flake check` runs formatting, Clippy, and unit tests, and `nix fmt` formats Nix files. `x86_64-darwin` uses the `nixpkgs-26.05-darwin` input because nixpkgs-unstable has no support for it.
- `rust-version` in `Cargo.toml` is the MSRV; CI checks the workspace with exactly that toolchain.

## Workspace Structure

- `crates/wirebench`: Core Rust testing library (`Lab`, `Cable`, `NatTable`, `GuestBinary`, `GuestProcess`).
- `crates/cargo-wirebench`: Cargo subcommand (`cargo wirebench doctor | cache | test`).
- `examples/reconnecting-app`: Standalone Cargo workspace (`[workspace]` with its own `Cargo.lock`, `exclude`d from the root `Cargo.toml`) providing unmodified Tokio TCP client/server binaries compiled to `aarch64-unknown-linux-musl` for E2E tests. Run `cargo fmt`, `cargo clippy`, and `cargo update` against `--manifest-path examples/reconnecting-app/Cargo.toml` separately.

- `proofs`: Lean 4 package (core library only) proving properties of models of the Rust arithmetic. Each file names the function it models; change the model and the proof together with that function.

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
(cd proofs && lake build --wfail)
```

## Snapshot Schema Maintenance

Whenever `unkernel-rs` is updated in `Cargo.toml` (`[workspace.dependencies]`) or base guest boot preparation changes, bump `SNAPSHOT_SCHEMA` in `crates/wirebench/src/snapshot.rs` in the same commit so cached `.ukram` files never collide across runtime ABIs.

## GitHub Actions Pinning

Workflows reference actions by exact version tag, and `.github/workflows/actions.lock` pins each tag to a commit SHA. After adding or updating an action, run `gh actions-lock` and commit the regenerated lock file.

## Release

Releases are triggered exclusively via GitHub Actions `workflow_dispatch` (`.github/workflows/release.yml`, OIDC Trusted Publishing to crates.io + GitHub Release with prebuilt binaries):

```bash
gh workflow list --repo conao3/rust-wirebench
gh workflow view release.yml --repo conao3/rust-wirebench --yaml | sed -n '1,80p'
gh workflow run release.yml --repo conao3/rust-wirebench --ref main -f version_bump=patch
```

The workflow refuses to run unless `ci.yml` has succeeded on `main` for the dispatched commit. The version commit it pushes does not trigger CI, so run `gh workflow run ci.yml --ref main` before releasing again from that commit. Archives receive build provenance attestations. Use `version_bump=minor` for breaking changes while the major version is 0.

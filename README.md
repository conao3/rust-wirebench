<p align="center">
  <img src="https://raw.githubusercontent.com/conao3/rust-wirebench/main/docs/assets/banner.png" alt="wirebench: Test unmodified Rust network binaries across real Linux micro-VMs with programmable L2 fault injection" width="880">
</p>

<p align="center"><strong>Test unmodified Rust network binaries across real Linux micro-VMs with programmable L2 fault injection</strong></p>

<p align="center">
  <a href="https://crates.io/crates/wirebench"><img src="https://img.shields.io/crates/v/wirebench" alt="crates.io"></a>
  <a href="https://docs.rs/wirebench"><img src="https://img.shields.io/docsrs/wirebench" alt="docs.rs"></a>
  <a href="https://github.com/conao3/rust-wirebench/releases"><img src="https://img.shields.io/github/v/release/conao3/rust-wirebench" alt="GitHub Release"></a>
  <a href="https://github.com/conao3/rust-wirebench/actions/workflows/ci.yml"><img src="https://github.com/conao3/rust-wirebench/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/conao3/rust-wirebench/blob/main/LICENSE"><img src="https://img.shields.io/github/license/conao3/rust-wirebench" alt="License: Apache-2.0"></a>
  <a href="https://github.com/conao3/rust-wirebench/blob/main/Cargo.toml"><img src="https://img.shields.io/badge/Rust-edition%202024-orange" alt="Rust edition 2024"></a>
  <a href="https://github.com/conao3/rust-wirebench/stargazers"><img src="https://img.shields.io/github/stars/conao3/rust-wirebench?style=flat" alt="GitHub stars"></a>
</p>

<p align="center">
  <a href="#why-wirebench">Why wirebench</a> |
  <a href="#install">Install</a> |
  <a href="#quick-example">Quick Example</a> |
  <a href="#benchmarks">Benchmarks</a> |
  <a href="#cli-cargo-wirebench">CLI</a> |
  <a href="#vm-runtime">VM Runtime</a> |
  <a href="#license">License</a>
</p>

# wirebench

## The problem

A client that talks to `127.0.0.1` in `cargo test` never loses its network. Reconnect loops,
timeouts, retransmits, Path MTU discovery, and NAT expiry stay untested until production,
because exercising them usually takes `sudo tc netem`, Docker networks, or a mocked socket that
is not the code you ship.

`wirebench` runs your **unmodified Rust binaries** (`tokio`, `reqwest`, `hyper`, etc.) on
**real Linux micro-VMs** and lets the test unplug the cable between them. No `sudo`, no Docker,
no KVM, no socket mocks.

## One command

With a test such as the [Quick Example](#quick-example) in your crate:

```bash
cargo test
```

## Before and after

Both outputs come from the same unmodified `reconnecting-client` in the bundled
[example app](https://github.com/conao3/rust-wirebench/tree/main/examples/reconnecting-app).

**Before**, on loopback, the reconnect path never runs:

```text
CONNECTED count=1
PONG seq=1 rtt_ms=0 reply=PONG seq=1 peer=127.0.0.1:41418
PONG seq=2 rtt_ms=0 reply=PONG seq=2 peer=127.0.0.1:41418
PONG seq=3 rtt_ms=0 reply=PONG seq=3 peer=127.0.0.1:41418
```

**After**, with `cable.cut()` and `cable.reconnect()` in the test:

```text
CONNECTED count=1
PONG seq=1 rtt_ms=2 reply=PONG seq=1 peer=10.0.0.1:47514
PONG seq=2 rtt_ms=2 reply=PONG seq=2 peer=10.0.0.1:47514
DISCONNECTED reason=timeout seq=3
RECONNECTED count=2
PONG seq=4 rtt_ms=1 reply=PONG seq=4 peer=10.0.0.1:47526
```

Built on [`unkernel-rs`](https://github.com/NJannasch/unkernel-rs) (`wasmtime` + Linux on WebAssembly).

## Why `wirebench`?

- **Real Linux TCP/IP stack:** No user-space socket shims (`turmoil`-style rewrites). Compile your actual server/client binaries for `aarch64-unknown-linux-musl` and run them unmodified across isolated Linux nodes.
- **Programmable virtual L2 cables:** Live fault injection directly from Rust test assertions:
  - `cable.cut()` / `cable.reconnect()`
  - `cable.set_delay(Duration)` / `cable.set_jitter(Duration)`
  - `cable.set_drop_rate(0.0..=1.0)` / `cable.set_duplicate_rate(0.0..=1.0)`
  - `cable.set_mtu(Some(bytes))` / `cable.set_mtu_with_pmtud(bytes)` (real ICMP Type 3 Code 4 Fragmentation Needed for Linux PMTUD)
  - `cable.set_bandwidth_bytes_per_sec(Some(125_000))` (bytes, not bits: this is 1 Mbit/s)
  - `cable.set_direction_faults(Direction::AtoB, LinkFaults::new().drop_rate(0.1))` (asymmetric links)
  - `cable.on_packet(|pkt| PacketAction::Forward | Drop | Delay(_) | Modify(_))` (single filter), or chain several with `cable.add_packet_filter(...)`
  - `cable.stats()` (forwarded frames plus drops by cause: cut, loss, MTU, filter, full queue, hop limit)
  - `lab.attach_nat(cable, wan_ip, Direction)` (stateful SNAT + conntrack table with `flush_conntrack()` & idle timeout)
  - `Lab::builder().pcap("lab.pcapng")` (Wireshark-compatible PCAPng capture)
- **Multi-node topologies:** Client/Server pairs, zero-VM virtual L2 switches (`builder.switch(...)`), and real Linux L3 routers (`builder.router(...)` with `net.ipv4.ip_forward=1` and `/proc/net/nf_conntrack`).
- **Fast startup via `.ukram` live-RAM snapshot cache:** Boots a base Linux VM once, caches its RAM snapshot in memory and on disk, and restores every test node in parallel via `kw_resume`.
- **Live streaming guest process API:** `node.spawn_binary(&bin, args)` streams stdout/stderr over `kwtty` with instant `wait_for_stdout(...)` wakeups and automatic cleanup on drop.

## Install

Add `wirebench` as a dev-dependency in your Rust crate:

```bash
cargo add --dev wirebench
rustup target add aarch64-unknown-linux-musl
```

Optional CLI (`cargo-wirebench`):

```bash
# Prebuilt binary via cargo-binstall
cargo binstall cargo-wirebench

# Or build from crates.io
cargo install cargo-wirebench
```

## Quick Example

```rust
use std::time::Duration;
use wirebench::{GuestBinary, Lab};

#[test]
fn client_recovers_after_cable_cut() -> wirebench::Result<()> {
    // Point GuestBinary::cargo_build at your crate (e.g. concat!(env!("CARGO_MANIFEST_DIR"), "/../my-app")).
    // "examples/reconnecting-app" below refers to this repository's bundled example crate:
    let server_bin = GuestBinary::cargo_build("examples/reconnecting-app", "echo-server")?;
    let client_bin = GuestBinary::cargo_build("examples/reconnecting-app", "reconnecting-client")?;

    let lab = Lab::builder()
        .seed(42)
        .node("server", |n| n.ip("10.0.0.2/24"))
        .node("client", |n| n.ip("10.0.0.1/24"))
        .cable("link", "client", "server")
        .build()?;

    let cable = lab.cable("link");
    let server = lab.node("server").spawn_binary(&server_bin, ["0.0.0.0:8080"])?;
    server.wait_for_stdout("LISTENING", Duration::from_secs(10))?;

    let client = lab.node("client").spawn_binary(&client_bin, ["10.0.0.2:8080"])?;
    client.wait_for_stdout("PONG seq=2", Duration::from_secs(10))?;

    cable.cut();
    client.wait_for_stdout("DISCONNECTED", Duration::from_secs(10))?;

    cable.reconnect();
    client.wait_for_stdout("RECONNECTED", Duration::from_secs(10))?;
    Ok(())
}
```

To check a topology without booting any guests, call `builder.validate()?` before
`builder.build()?`. Builder methods never panic on malformed input: validation reports every
problem at once, covering invalid addresses, routes, and gateways, VM resources, endpoint and
cable names, link references, duplicate MAC and IPv4 addresses, node MTU outside `68..=65535`,
and cabling loops between virtual switches. It neither preloads artifacts nor opens a packet
capture file. `build()` also validates before taking those steps and reports guest network
configuration errors separately.

## Benchmarks

Measured on a Linux `x86_64` host running a Linux 7.3.4+ `aarch64` kernel with an Alpine rootfs (`128 MiB` RAM per node):

<p align="center">
  <img src="https://raw.githubusercontent.com/conao3/rust-wirebench/main/docs/assets/startup-benchmark.png" alt="Worst-case total lab startup: 2-node cold boot 3,598 ms, 2-node from disk cache 376 ms, 2-node from memory cache 175 ms, 3-node routed from memory cache 224 ms" width="760">
</p>

| Scenario | VM Boot/Restore | Guest Net Config | Total Lab Startup |
| --- | --- | --- | --- |
| 2-node cold boot (`snapshot_cache(false)`) | ~3,299-3,393 ms | ~54-205 ms | ~3,353-3,598 ms |
| 2-node warm `.ukram` DiskCache (first test in process) | ~36 ms | ~32 ms | ~376 ms (incl. 308 ms `.ukram` load) |
| 2-node warm `.ukram` MemoryCache (subsequent tests) | ~33-94 ms | ~34-81 ms | **~68-175 ms** |
| 3-node routed topology (`Client <-> Router <-> Server`, MemoryCache) | ~36-98 ms | ~46-126 ms | **~82-224 ms** |

Base snapshot file size: **4.9 MiB** compressed (`.ukram`).
Baseline real kernel-to-kernel ICMP RTT: **0.23-0.89 ms**; unmodified Tokio TCP ping-pong RTT: **0-3 ms** (under `cable.set_delay(80ms)`: **161-164 ms**).

Reproduce locally on your machine:

```bash
cargo test --locked --release -p wirebench --test e2e_network_lab e2e_snapshot_cache_vs_cold_boot_benchmark -- --nocapture
```

## CLI (`cargo-wirebench`)

```bash
cargo wirebench doctor          # Check rustc, the guest target, cross-linkers, and cache
cargo wirebench cache           # Pre-warm the base Linux 7.x .ukram live-RAM snapshot
cargo wirebench cache --rebuild --memory-mib 256 --cpus 2 --distro alpine
cargo wirebench cache --clear   # Clear cached wirebench snapshots
cargo wirebench test --guest-manifest-dir examples/reconnecting-app \
  --guest-bin echo-server --guest-bin reconnecting-client -- --release
```

`doctor` exits with status 1 when `rustc`, the `aarch64-unknown-linux-musl` target, or every
supported cross-linker is missing, so it can gate a CI job.

## VM Runtime

Wirebench uses `unkernel-rs` 0.13.0. Each lab node attaches its own fabric port to
`eth0` through `NetDeviceFactory`. With the snapshot cache enabled, Wirebench
restores each node from a shared base RAM snapshot using `RamSnapshot::restore_with_options`.

## Release

Releases are published via GitHub Actions OIDC Trusted Publishing (`.github/workflows/release.yml`):

```bash
gh workflow run release.yml --repo conao3/rust-wirebench --ref main -f version_bump=patch
```

Each release ships `cargo-wirebench` for Linux (glibc and static musl) and macOS on `x86_64` and
`aarch64`, and for Windows on `x86_64`. Verify the build provenance of a downloaded archive, for example:

```bash
gh attestation verify cargo-wirebench-v0.2.0-x86_64-unknown-linux-musl.tgz --repo conao3/rust-wirebench
```

## Verification

Property tests (`proptest`) cover the frame parsers, checksums, subnet matching, and NAT table.
[`proofs/`](https://github.com/conao3/rust-wirebench/tree/main/proofs) holds Lean 4 proofs of
models of the checksum, subnet, and NAT port-cursor arithmetic; CI builds them.

## License

Licensed under [Apache-2.0](https://github.com/conao3/rust-wirebench/blob/main/LICENSE).

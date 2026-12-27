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
  <a href="#quick-start">Quick Start</a> |
  <a href="#before-and-after">Before and After</a> |
  <a href="#quick-example">Quick Example</a> |
  <a href="#benchmarks">Benchmarks</a> |
  <a href="#documentation">Documentation</a> |
  <a href="#license">License</a>
</p>

# wirebench

A client talking to `127.0.0.1` in `cargo test` never loses its network. Reconnect loops, timeouts, retransmits, Path MTU discovery, and NAT expiry stay untested until production because exercising them usually requires `sudo tc netem`, Docker networks, or socket mocks.

`wirebench` runs unmodified Rust binaries (`tokio`, `reqwest`, `hyper`) inside real Linux micro-VMs built on [`unkernel-rs`](https://github.com/NJannasch/unkernel-rs) (`wasmtime` + Linux on WebAssembly) and lets your tests cut cables, inject latency or packet loss, enforce MTU limits, and flush NAT conntrack entries without `sudo`, Docker, or KVM.

## Quick Start

Add `wirebench` as a dev-dependency and install the guest target:

```bash
cargo add --dev wirebench
rustup target add aarch64-unknown-linux-musl
cargo test
```

Install the optional CLI (`cargo-wirebench`) to pre-warm snapshots or run environment checks:

```bash
cargo install cargo-wirebench
cargo wirebench doctor
```

## Before and After

Both outputs come from the same unmodified `reconnecting-client` in [`examples/reconnecting-app`](https://github.com/conao3/rust-wirebench/tree/main/examples/reconnecting-app).

**Before** (loopback, reconnect path never runs):

```text
CONNECTED count=1
PONG seq=1 rtt_ms=0 reply=PONG seq=1 peer=127.0.0.1:41418
PONG seq=2 rtt_ms=0 reply=PONG seq=2 peer=127.0.0.1:41418
PONG seq=3 rtt_ms=0 reply=PONG seq=3 peer=127.0.0.1:41418
```

**After** (with `cable.cut()` and `cable.reconnect()` in the test):

```text
CONNECTED count=1
PONG seq=1 rtt_ms=2 reply=PONG seq=1 peer=10.0.0.1:47514
PONG seq=2 rtt_ms=2 reply=PONG seq=2 peer=10.0.0.1:47514
DISCONNECTED reason=timeout seq=3
RECONNECTED count=2
PONG seq=4 rtt_ms=1 reply=PONG seq=4 peer=10.0.0.1:47526
```

## Quick Example

```rust
use std::time::Duration;
use wirebench::{GuestBinary, Lab};

#[test]
fn client_recovers_after_cable_cut() -> wirebench::Result<()> {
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

## Key Capabilities

- **Real Linux TCP/IP stack:** Compile server and client binaries for `aarch64-unknown-linux-musl` and run them unmodified across isolated Linux nodes.
- **Programmable virtual L2 cables:** Inject cable cuts, delay, jitter, loss, duplication, bandwidth caps, ICMP PMTUD MTU limits, asymmetric faults, packet filters, stateful SNAT/conntrack, and PCAPng capture.
- **Multi-node topologies:** Build client/server pairs, virtual L2 switches (`builder.switch`), and real Linux L3 routers (`builder.router`) with pre-boot `builder.validate()?`.
- **Live-RAM snapshot cache:** Restore every test node in parallel from a cached 4.9 MiB `.ukram` snapshot instead of cold-booting Linux per test.

## Benchmarks

Measured on a Linux `x86_64` host running a Linux 7.3.4+ `aarch64` kernel with Alpine rootfs (`128 MiB` RAM per node):

<p align="center">
  <img src="https://raw.githubusercontent.com/conao3/rust-wirebench/main/docs/assets/startup-benchmark.png" alt="Worst-case total lab startup: 2-node cold boot 3,598 ms, 2-node from disk cache 376 ms, 2-node from memory cache 175 ms, 3-node routed from memory cache 224 ms" width="760">
</p>

| Scenario | Total Lab Startup |
| --- | --- |
| 2-node cold boot (`snapshot_cache(false)`) | ~3,353-3,598 ms |
| 2-node warm `.ukram` DiskCache (first test in process) | ~376 ms |
| 2-node warm `.ukram` MemoryCache (subsequent tests) | **~68-175 ms** |
| 3-node routed (`Client <-> Router <-> Server`, MemoryCache) | **~82-224 ms** |

## Documentation

- [Reference](docs/reference.md): fault injection API, topology validation, benchmark breakdown, `cargo-wirebench` CLI, VM runtime, Lean 4 / `proptest` verification, and release verification.

## License

Licensed under [Apache-2.0](https://github.com/conao3/rust-wirebench/blob/main/LICENSE).

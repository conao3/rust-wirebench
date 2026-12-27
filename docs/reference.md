# Reference

## Fault injection API

Programmable virtual L2 cables expose live fault controls from Rust test assertions:

- `cable.cut()` and `cable.reconnect()`
- `cable.set_delay(Duration)` and `cable.set_jitter(Duration)`
- `cable.set_drop_rate(0.0..=1.0)` and `cable.set_duplicate_rate(0.0..=1.0)`
- `cable.set_mtu(Some(bytes))` and `cable.set_mtu_with_pmtud(bytes)` (real ICMP Type 3 Code 4 Fragmentation Needed for Linux PMTUD)
- `cable.set_bandwidth_bytes_per_sec(Some(125_000))` (bytes per second; `125_000` is 1 Mbit/s)
- `cable.set_direction_faults(Direction::AtoB, LinkFaults::new().drop_rate(0.1))` (asymmetric links)
- `cable.on_packet(|pkt| PacketAction::Forward | Drop | Delay(_) | Modify(_))` (single filter) or `cable.add_packet_filter(...)` (chained filters)
- `cable.stats()` (forwarded frames plus drops by cause: cut, loss, MTU, filter, full queue, hop limit)
- `lab.attach_nat(cable, wan_ip, Direction)` (stateful SNAT and conntrack table with `flush_conntrack()` and idle timeout)
- `Lab::builder().pcap("lab.pcapng")` (Wireshark-compatible PCAPng capture)

## Topologies and validation

- **Multi-node topologies:** Client/Server pairs, zero-VM virtual L2 switches (`builder.switch(...)`), and real Linux L3 routers (`builder.router(...)` with `net.ipv4.ip_forward=1` and `/proc/net/nf_conntrack`).
- **Live streaming guest process API:** `node.spawn_binary(&bin, args)` streams stdout and stderr over `kwtty` with `wait_for_stdout(...)` wakeups and automatic cleanup on drop.
- **Pre-boot validation:** Call `builder.validate()?` before `builder.build()?` to check a topology without booting guests. Builder methods do not panic on malformed input: validation reports every issue at once, covering invalid addresses, routes, and gateways, VM resources, endpoint and cable names, link references, duplicate MAC and IPv4 addresses, node MTU outside `68..=65535`, and cabling loops between virtual switches. `validate()` does not preload artifacts or open a packet capture file; `build()` runs validation first and reports guest network configuration errors separately.

## Benchmarks

Measured on a Linux `x86_64` host running a Linux 7.3.4+ `aarch64` kernel with an Alpine rootfs (`128 MiB` RAM per node):

| Scenario | VM Boot/Restore | Guest Net Config | Total Lab Startup |
| --- | --- | --- | --- |
| 2-node cold boot (`snapshot_cache(false)`) | ~3,299-3,393 ms | ~54-205 ms | ~3,353-3,598 ms |
| 2-node warm `.ukram` DiskCache (first test in process) | ~36 ms | ~32 ms | ~376 ms (incl. 308 ms `.ukram` load) |
| 2-node warm `.ukram` MemoryCache (subsequent tests) | ~33-94 ms | ~34-81 ms | **~68-175 ms** |
| 3-node routed topology (`Client <-> Router <-> Server`, MemoryCache) | ~36-98 ms | ~46-126 ms | **~82-224 ms** |

Base snapshot file size: **4.9 MiB** compressed (`.ukram`).
Baseline kernel-to-kernel ICMP RTT: **0.23-0.89 ms**; unmodified Tokio TCP ping-pong RTT: **0-3 ms** (under `cable.set_delay(80ms)`: **161-164 ms**).

Reproduce locally:

```bash
cargo test --locked --release -p wirebench --test e2e_network_lab e2e_snapshot_cache_vs_cold_boot_benchmark -- --nocapture
```

## CLI (`cargo-wirebench`)

Install the optional CLI:

```bash
cargo binstall cargo-wirebench
# Or build from crates.io
cargo install cargo-wirebench
```

Common commands:

```bash
cargo wirebench doctor          # Check rustc, the guest target, cross-linkers, and cache
cargo wirebench cache           # Pre-warm the base Linux 7.x .ukram live-RAM snapshot
cargo wirebench cache --rebuild --memory-mib 256 --cpus 2 --distro alpine
cargo wirebench cache --clear   # Clear cached wirebench snapshots
cargo wirebench test --guest-manifest-dir examples/reconnecting-app \
  --guest-bin echo-server --guest-bin reconnecting-client -- --release
```

`doctor` exits with status 1 when `rustc`, the `aarch64-unknown-linux-musl` target, or every supported cross-linker is missing, so it can gate a CI job.

## VM runtime

Wirebench uses [`unkernel-rs`](https://github.com/NJannasch/unkernel-rs) 0.13.0 (`wasmtime` + Linux on WebAssembly). Each lab node attaches its own fabric port to `eth0` through `NetDeviceFactory`. With the snapshot cache enabled, Wirebench boots a base Linux VM once, caches its `.ukram` RAM snapshot in memory and on disk, and restores each node in parallel via `RamSnapshot::restore_with_options` (`kw_resume`).

## Verification

Property tests (`proptest`) cover the frame parsers, checksums, subnet matching, and NAT table.
[`proofs/`](https://github.com/conao3/rust-wirebench/tree/main/proofs) holds Lean 4 proofs of models of the checksum, subnet, and NAT port-cursor arithmetic; CI builds them.

## Release

Releases are published via GitHub Actions OIDC Trusted Publishing (`.github/workflows/release.yml`):

```bash
gh workflow run release.yml --repo conao3/rust-wirebench --ref main -f version_bump=patch
```

Each release ships `cargo-wirebench` for Linux (glibc and static musl) and macOS on `x86_64` and `aarch64`, and for Windows on `x86_64`. Verify build provenance with:

```bash
gh attestation verify cargo-wirebench-v0.2.0-x86_64-unknown-linux-musl.tgz --repo conao3/rust-wirebench
```

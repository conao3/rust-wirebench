# `wirebench-unkernel`

Internal runtime crate for [`wirebench`](https://github.com/conao3/rust-wirebench), derived from [`unkernel-rs`](https://github.com/NJannasch/unkernel-rs) `v0.11.3` by Nils Jannasch (MIT OR Apache-2.0).

Adds two minimal, backwards-compatible hooks on top of upstream `unkernel-rs`:
1. `NetDeviceFactory` and `VmConfig::net_device` to attach custom L2 `NetDevice` fabrics to guest `eth0` / `IRQ_NET_BIT`.
2. `RamSnapshot::restore_with_config` to restore a cached base Linux 7.x RAM snapshot into multiple independent nodes with distinct `NetDevice` instances.

See [`patches/unkernel-rs-net-device-hook.patch`](https://github.com/conao3/rust-wirebench/blob/main/patches/unkernel-rs-net-device-hook.patch) for the exact diff against upstream `unkernel-rs v0.11.3`.

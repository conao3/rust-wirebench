//! `wirebench` — A miniature real Linux 7.x TCP/IP network & fault-injection lab inside `cargo test`.
//!
//! Powered by [`unkernel_rs`] (`wasmtime` + unmodified Linux 7.x kernel), `wirebench` boots multiple
//! real Linux nodes (clients, servers, L3 routers) in-process with zero `sudo`, zero Docker, and
//! zero socket mocking. Virtual L2 cables expose live fault injection (`cut`, `reconnect`,
//! `set_delay`, `set_jitter`, `set_drop_rate`, `set_mtu`, `set_mtu_with_pmtud`, `set_bandwidth_bps`,
//! `on_packet`, and stateful SNAT [`NatTable`]).

pub mod binary;
pub mod fabric;
pub mod lab;
pub mod nat;
pub mod packet;
pub mod process;
pub mod snapshot;

pub use anyhow::Result;
pub use binary::{GUEST_TARGET, GuestBinary};
pub use fabric::{
    Cable, CableStats, Direction, Fabric, FabricPort, LinkFaults, PacketAction, PacketContext,
};
pub use lab::{Lab, LabBuilder, LabTimings, Node, NodeBuilder};
pub use nat::{ConntrackEntry, NatTable};
pub use packet::{
    ArpSummary, ETH_ARP, ETH_IP, ETH_IPV6, Ipv4Summary, PROTO_ICMP, PROTO_TCP, PROTO_UDP,
};
pub use process::{ExitStatus, GuestProcess, SpawnOptions};
pub use snapshot::{SnapshotAcquireInfo, SnapshotOrigin, clear_snapshot_cache};
pub use unkernel_rs::{ExecOptions, ExecResult};

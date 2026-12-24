//! `wirebench`: A miniature real Linux 7.x TCP/IP network & fault-injection lab inside `cargo test`.
//!
//! Powered by [`unkernel_rs`] (`wasmtime` + unmodified Linux 7.x kernel), `wirebench` boots multiple
//! real Linux nodes (clients, servers, L3 routers) in-process with zero `sudo`, zero Docker, and
//! zero socket mocking. Virtual L2 cables expose live fault injection (`cut`, `reconnect`,
//! `set_delay`, `set_jitter`, `set_drop_rate`, `set_mtu`, `set_mtu_with_pmtud`,
//! `set_bandwidth_bytes_per_sec`, `add_packet_filter`, and stateful SNAT [`NatTable`]).
//!
//! # API surface
//!
//! Everything a test needs is re-exported from the crate root. The modules stay public for
//! their documentation and for a few helpers (frame parsers in [`packet`], cache paths in
//! [`snapshot`], toolchain probes in [`binary`]); the fabric wiring, snapshot acquisition, MAC
//! rewriting, and PCAPng writer are crate-private. Data structs and [`SnapshotOrigin`] are
//! `#[non_exhaustive]`: read their fields freely, and build [`LinkFaults`] and [`SpawnOptions`]
//! through their constructors and chained setters.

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
    Cable, CableStats, Direction, Fabric, LinkFaults, PacketAction, PacketContext, PacketFilterId,
};
pub use lab::{Lab, LabBuilder, LabTimings, Node, NodeBuilder};
pub use nat::{ConntrackEntry, NatTable};
pub use packet::{
    ArpSummary, ETH_ARP, ETH_IP, ETH_IPV6, Ipv4Summary, PROTO_ICMP, PROTO_TCP, PROTO_UDP,
};
pub use process::{ExitStatus, GuestProcess, SpawnOptions};
pub use snapshot::{
    SnapshotAcquireInfo, SnapshotOrigin, clear_snapshot_cache, snapshot_dir, warm_snapshot_cache,
};
pub use unkernel_rs::{ExecOptions, ExecResult};

//! Stateful IPv4 SNAT (Masquerade) + Conntrack filter attachable to any [`crate::Cable`].
//!
//! Because upstream `unkernel.wasm`'s Linux 7.x kernel compiles `CONFIG_NF_CONNTRACK` without
//! `iptables`/`nft` userspace binaries in the 4 MiB Alpine rootfs, [`NatTable`] lets tests
//! exercise real stateful NAT translation, ephemeral port mapping, idle conntrack eviction, and
//! NAT state flushes (`flush_conntrack()`) completely offline with zero guest setup.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::fabric::{Cable, Direction, PacketAction, PacketContext};
use crate::packet::{
    ETH_HDR_LEN, ETH_IP, PROTO_ICMP, PROTO_TCP, PROTO_UDP, internet_checksum, parse_ipv4,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    lan_ip: Ipv4Addr,
    lan_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReverseKey {
    proto: u8,
    wan_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

/// Snapshot of a live conntrack mapping inside [`NatTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConntrackEntry {
    pub proto: u8,
    pub lan_ip: Ipv4Addr,
    pub lan_port: u16,
    pub wan_ip: Ipv4Addr,
    pub wan_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub packets: u64,
}

struct Mapping {
    flow: FlowKey,
    wan_port: u16,
    last_seen: Instant,
    packets: u64,
}

struct NatInner {
    wan_ip: Ipv4Addr,
    outbound_dir: Direction,
    idle_timeout: Duration,
    next_port: u16,
    forward: HashMap<FlowKey, Mapping>,
    reverse: HashMap<ReverseKey, FlowKey>,
    dropped_unmapped: u64,
}

/// Live handle to a stateful SNAT / Conntrack engine installed on a [`Cable`].
#[derive(Clone)]
pub struct NatTable {
    inner: Arc<Mutex<NatInner>>,
}

impl NatTable {
    /// Attach a stateful SNAT (Masquerade) engine onto `cable`.
    ///
    /// - Frames traveling in `outbound_dir` (e.g. `Direction::AtoB`, router->server) have their
    ///   source IP rewritten to `wan_ip` and source port mapped to an ephemeral WAN port.
    /// - Return frames in the opposite direction matching a live conntrack entry have their
    ///   destination IP/port restored to the original LAN host; unmatched inbound frames are
    ///   dropped (real stateful firewall / symmetric NAT behavior!).
    pub fn attach(cable: &Cable, wan_ip: Ipv4Addr, outbound_dir: Direction) -> Self {
        let table = Self {
            inner: Arc::new(Mutex::new(NatInner {
                wan_ip,
                outbound_dir,
                idle_timeout: Duration::from_secs(60),
                next_port: 40_000,
                forward: HashMap::new(),
                reverse: HashMap::new(),
                dropped_unmapped: 0,
            })),
        };
        let cloned = table.clone();
        cable.on_packet(move |ctx| cloned.process(ctx));
        table
    }

    /// Configure the conntrack idle timeout (mappings older than this are evicted).
    pub fn set_idle_timeout(&self, timeout: Duration) {
        self.inner.lock().unwrap().idle_timeout = timeout;
    }

    /// Immediately flush all conntrack mappings (simulates a NAT reboot or table expiry).
    pub fn flush_conntrack(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.forward.clear();
        inner.reverse.clear();
    }

    /// Return all currently active conntrack entries.
    pub fn entries(&self) -> Vec<ConntrackEntry> {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        evict_expired(&mut inner, now);
        let wan_ip = inner.wan_ip;
        inner
            .forward
            .values()
            .map(|m| ConntrackEntry {
                proto: m.flow.proto,
                lan_ip: m.flow.lan_ip,
                lan_port: m.flow.lan_port,
                wan_ip,
                wan_port: m.wan_port,
                remote_ip: m.flow.remote_ip,
                remote_port: m.flow.remote_port,
                packets: m.packets,
            })
            .collect()
    }

    /// Number of unsolicited / expired inbound packets dropped by the stateful NAT.
    pub fn dropped_unmapped(&self) -> u64 {
        self.inner.lock().unwrap().dropped_unmapped
    }

    fn process(&self, ctx: &PacketContext<'_>) -> PacketAction {
        if ctx.ethertype != ETH_IP {
            return PacketAction::Forward;
        }
        let Some(ip) = parse_ipv4(ctx.frame) else {
            return PacketAction::Forward;
        };
        if !matches!(ip.protocol, PROTO_TCP | PROTO_UDP | PROTO_ICMP) {
            return PacketAction::Forward;
        }

        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        evict_expired(&mut inner, now);

        let (src_port, dst_port) = match ip.protocol {
            PROTO_TCP | PROTO_UDP => match (ip.src_port, ip.dst_port) {
                (Some(s), Some(d)) => (s, d),
                _ => return PacketAction::Forward,
            },
            PROTO_ICMP => {
                // Use ICMP Echo ID (bytes 4..6 of ICMP header) as pseudo-port
                let l4_off = ETH_HDR_LEN + ip.ihl_bytes;
                if ctx.frame.len() < l4_off + 6 {
                    return PacketAction::Forward;
                }
                let id = u16::from_be_bytes([ctx.frame[l4_off + 4], ctx.frame[l4_off + 5]]);
                (id, id)
            }
            _ => return PacketAction::Forward,
        };

        if ctx.direction == inner.outbound_dir {
            // Do not SNAT traffic already originating from the WAN IP itself
            if ip.src_ip == inner.wan_ip {
                return PacketAction::Forward;
            }
            let flow = FlowKey {
                proto: ip.protocol,
                lan_ip: ip.src_ip,
                lan_port: src_port,
                remote_ip: ip.dst_ip,
                remote_port: dst_port,
            };
            let wan_ip = inner.wan_ip;
            let wan_port = if let Some(m) = inner.forward.get_mut(&flow) {
                m.last_seen = now;
                m.packets += 1;
                m.wan_port
            } else {
                let port = allocate_port(&mut inner, ip.protocol, ip.dst_ip, dst_port);
                inner.forward.insert(
                    flow,
                    Mapping {
                        flow,
                        wan_port: port,
                        last_seen: now,
                        packets: 1,
                    },
                );
                inner.reverse.insert(
                    ReverseKey {
                        proto: ip.protocol,
                        wan_port: port,
                        remote_ip: ip.dst_ip,
                        remote_port: dst_port,
                    },
                    flow,
                );
                port
            };

            let rewritten =
                rewrite_ipv4_nat(ctx.frame, ip.ihl_bytes, ip.protocol, true, wan_ip, wan_port);
            PacketAction::Modify(rewritten)
        } else {
            // Inbound return traffic destined to `wan_ip`
            if ip.dst_ip != inner.wan_ip {
                return PacketAction::Forward;
            }
            let rev = ReverseKey {
                proto: ip.protocol,
                wan_port: dst_port,
                remote_ip: ip.src_ip,
                remote_port: src_port,
            };
            let Some(&flow) = inner.reverse.get(&rev) else {
                inner.dropped_unmapped += 1;
                return PacketAction::Drop;
            };
            if let Some(m) = inner.forward.get_mut(&flow) {
                m.last_seen = now;
                m.packets += 1;
            }
            let rewritten = rewrite_ipv4_nat(
                ctx.frame,
                ip.ihl_bytes,
                ip.protocol,
                false,
                flow.lan_ip,
                flow.lan_port,
            );
            PacketAction::Modify(rewritten)
        }
    }
}

fn evict_expired(inner: &mut NatInner, now: Instant) {
    let timeout = inner.idle_timeout;
    let expired: Vec<FlowKey> = inner
        .forward
        .iter()
        .filter(|(_, m)| now.saturating_duration_since(m.last_seen) >= timeout)
        .map(|(k, _)| *k)
        .collect();
    for k in expired {
        if let Some(m) = inner.forward.remove(&k) {
            inner.reverse.remove(&ReverseKey {
                proto: k.proto,
                wan_port: m.wan_port,
                remote_ip: k.remote_ip,
                remote_port: k.remote_port,
            });
        }
    }
}

fn allocate_port(inner: &mut NatInner, proto: u8, remote_ip: Ipv4Addr, remote_port: u16) -> u16 {
    for _ in 0..20_000 {
        let candidate = inner.next_port;
        inner.next_port = if inner.next_port >= 60_000 {
            40_000
        } else {
            inner.next_port + 1
        };
        let rev = ReverseKey {
            proto,
            wan_port: candidate,
            remote_ip,
            remote_port,
        };
        if !inner.reverse.contains_key(&rev) {
            return candidate;
        }
    }
    inner.next_port
}

fn rewrite_ipv4_nat(
    frame: &[u8],
    ihl: usize,
    proto: u8,
    is_src: bool,
    new_ip: Ipv4Addr,
    new_port: u16,
) -> Vec<u8> {
    let mut out = frame.to_vec();
    let ip_start = ETH_HDR_LEN;
    let total_len = u16::from_be_bytes([out[ip_start + 2], out[ip_start + 3]]) as usize;
    let ip_end = (ip_start + total_len).min(out.len());
    let l4_start = ip_start + ihl;

    if is_src {
        out[ip_start + 12..ip_start + 16].copy_from_slice(&new_ip.octets());
    } else {
        out[ip_start + 16..ip_start + 20].copy_from_slice(&new_ip.octets());
    }

    // Recompute IPv4 header checksum
    out[ip_start + 10..ip_start + 12].copy_from_slice(&[0, 0]);
    let ip_ck = internet_checksum(&out[ip_start..l4_start]);
    out[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());

    // Rewrite L4 port / ICMP ID and recompute L4 checksum
    match proto {
        PROTO_TCP if ip_end >= l4_start + 20 => {
            let port_off = if is_src { l4_start } else { l4_start + 2 };
            out[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
            out[l4_start + 16..l4_start + 18].copy_from_slice(&[0, 0]);
            let ck = l4_checksum(
                &out[ip_start + 12..ip_start + 20],
                PROTO_TCP,
                &out[l4_start..ip_end],
            );
            out[l4_start + 16..l4_start + 18].copy_from_slice(&ck.to_be_bytes());
        }
        PROTO_UDP if ip_end >= l4_start + 8 => {
            let port_off = if is_src { l4_start } else { l4_start + 2 };
            out[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
            out[l4_start + 6..l4_start + 8].copy_from_slice(&[0, 0]);
            let ck = l4_checksum(
                &out[ip_start + 12..ip_start + 20],
                PROTO_UDP,
                &out[l4_start..ip_end],
            );
            let ck = if ck == 0 { 0xffff } else { ck };
            out[l4_start + 6..l4_start + 8].copy_from_slice(&ck.to_be_bytes());
        }
        PROTO_ICMP if ip_end >= l4_start + 8 => {
            out[l4_start + 4..l4_start + 6].copy_from_slice(&new_port.to_be_bytes());
            out[l4_start + 2..l4_start + 4].copy_from_slice(&[0, 0]);
            let ck = internet_checksum(&out[l4_start..ip_end]);
            out[l4_start + 2..l4_start + 4].copy_from_slice(&ck.to_be_bytes());
        }
        _ => {}
    }
    out
}

fn l4_checksum(src_dst_ips: &[u8], proto: u8, l4_bytes: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + l4_bytes.len());
    buf.extend_from_slice(src_dst_ips); // 8 bytes: src_ip + dst_ip
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(l4_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(l4_bytes);
    internet_checksum(&buf)
}

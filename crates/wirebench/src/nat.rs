//! Stateful IPv4 SNAT (Masquerade) + Conntrack filter attachable to any [`crate::Cable`].
//!
//! Because upstream `unkernel.wasm`'s Linux 7.x kernel compiles `CONFIG_NF_CONNTRACK` without
//! `iptables`/`nft` userspace binaries in the 4 MiB Alpine rootfs, [`NatTable`] lets tests
//! exercise real stateful NAT translation, ephemeral port mapping, idle conntrack eviction, and
//! NAT state flushes (`flush_conntrack()`) completely offline with zero guest setup.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::fabric::{Cable, Direction, PacketAction, PacketContext};
use crate::packet::{
    ETH_HDR_LEN, ETH_IP, PROTO_ICMP, PROTO_TCP, PROTO_UDP, internet_checksum, is_icmp_error_type,
    parse_ipv4,
};

const EPHEMERAL_PORT_MIN: u16 = 40_000;
const EPHEMERAL_PORT_MAX: u16 = 60_000;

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
#[non_exhaustive]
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
    port_min: u16,
    port_max: u16,
    next_port: u16,
    /// No mapping expires before this instant, so [`evict_expired`] skips its table scan until
    /// then. `None` when the timeout reaches past the clock range.
    evict_after: Option<Instant>,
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
    /// - Installed in a dedicated NAT slot on `cable` so user [`Cable::on_packet`] hooks and
    ///   [`Cable::clear_faults`] do not detach the NAT engine.
    pub fn attach(cable: &Cable, wan_ip: Ipv4Addr, outbound_dir: Direction) -> Self {
        let table =
            Self::new_standalone(wan_ip, outbound_dir, EPHEMERAL_PORT_MIN, EPHEMERAL_PORT_MAX);
        let cloned = table.clone();
        cable.set_nat_filter(outbound_dir, move |ctx| cloned.process(ctx));
        table
    }

    fn new_standalone(
        wan_ip: Ipv4Addr,
        outbound_dir: Direction,
        port_min: u16,
        port_max: u16,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(NatInner {
                wan_ip,
                outbound_dir,
                idle_timeout: Duration::from_secs(60),
                port_min,
                port_max,
                next_port: port_min,
                evict_after: Some(Instant::now()),
                forward: HashMap::new(),
                reverse: HashMap::new(),
                dropped_unmapped: 0,
            })),
        }
    }

    /// Configure the conntrack idle timeout (mappings older than this are evicted).
    pub fn set_idle_timeout(&self, timeout: Duration) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.idle_timeout = timeout;
        // A shorter timeout can expire live mappings earlier: scan again on the next packet.
        inner.evict_after = Some(Instant::now());
    }

    /// Immediately flush all conntrack mappings (simulates a NAT reboot or table expiry).
    pub fn flush_conntrack(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.forward.clear();
        inner.reverse.clear();
    }

    /// Return all currently active conntrack entries.
    pub fn entries(&self) -> Vec<ConntrackEntry> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped_unmapped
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

        let ip_end = ETH_HDR_LEN + (ip.total_len as usize);
        let l4_off = ETH_HDR_LEN + ip.ihl_bytes;
        let more_fragments = ip.more_fragments;
        let frag_offset = ip.fragment_offset;

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        evict_expired(&mut inner, now);

        // Non-initial IPv4 fragments carry no L4 header: never corrupt payload bytes as ports.
        if frag_offset != 0 {
            if ctx.direction == inner.outbound_dir {
                if ip.src_ip == inner.wan_ip {
                    return PacketAction::Forward;
                }
                let wan_ip = inner.wan_ip;
                return PacketAction::Modify(rewrite_ipv4_addr_only(
                    ctx.frame,
                    ip.ihl_bytes,
                    true,
                    wan_ip,
                ));
            } else {
                if ip.dst_ip != inner.wan_ip {
                    return PacketAction::Forward;
                }
                // Match non-initial inbound fragment only when a unique LAN host has an active
                // session for `(proto, remote_ip)`.
                let lan_hosts: HashSet<Ipv4Addr> = inner
                    .forward
                    .keys()
                    .filter(|k| k.proto == ip.protocol && k.remote_ip == ip.src_ip)
                    .map(|k| k.lan_ip)
                    .collect();
                if lan_hosts.len() == 1
                    && let Some(&lan_ip) = lan_hosts.iter().next()
                {
                    return PacketAction::Modify(rewrite_ipv4_addr_only(
                        ctx.frame,
                        ip.ihl_bytes,
                        false,
                        lan_ip,
                    ));
                }
                inner.dropped_unmapped += 1;
                return PacketAction::Drop;
            }
        }

        // Handle ICMP Echo vs ICMP Error / informational messages explicitly.
        if ip.protocol == PROTO_ICMP {
            if ip_end < l4_off + 8 {
                return PacketAction::Forward;
            }
            let icmp_type = ctx.frame[l4_off];
            if ctx.direction == inner.outbound_dir {
                if ip.src_ip == inner.wan_ip || icmp_type != 8 {
                    return PacketAction::Forward;
                }
                let lan_id = u16::from_be_bytes([ctx.frame[l4_off + 4], ctx.frame[l4_off + 5]]);
                let flow = FlowKey {
                    proto: PROTO_ICMP,
                    lan_ip: ip.src_ip,
                    lan_port: lan_id,
                    remote_ip: ip.dst_ip,
                    remote_port: 0,
                };
                let wan_ip = inner.wan_ip;
                let Some(wan_id) = get_or_insert_mapping(&mut inner, flow, now) else {
                    return PacketAction::Drop;
                };
                return PacketAction::Modify(rewrite_ipv4_nat(
                    ctx.frame,
                    ip.ihl_bytes,
                    PROTO_ICMP,
                    true,
                    ip.src_ip,
                    lan_id,
                    wan_ip,
                    wan_id,
                    more_fragments,
                ));
            } else {
                if ip.dst_ip != inner.wan_ip {
                    return PacketAction::Forward;
                }
                if icmp_type == 0 {
                    let wan_id = u16::from_be_bytes([ctx.frame[l4_off + 4], ctx.frame[l4_off + 5]]);
                    let rev = ReverseKey {
                        proto: PROTO_ICMP,
                        wan_port: wan_id,
                        remote_ip: ip.src_ip,
                        remote_port: 0,
                    };
                    let Some(&flow) = inner.reverse.get(&rev) else {
                        inner.dropped_unmapped += 1;
                        return PacketAction::Drop;
                    };
                    if let Some(m) = inner.forward.get_mut(&flow) {
                        m.last_seen = now;
                        m.packets += 1;
                    }
                    return PacketAction::Modify(rewrite_ipv4_nat(
                        ctx.frame,
                        ip.ihl_bytes,
                        PROTO_ICMP,
                        false,
                        inner.wan_ip,
                        wan_id,
                        flow.lan_ip,
                        flow.lan_port,
                        more_fragments,
                    ));
                }
                if is_icmp_error_type(icmp_type) {
                    if let Some(translated) = translate_inbound_icmp_error(
                        &mut inner,
                        ctx.frame,
                        ip.ihl_bytes,
                        ip_end,
                        now,
                    ) {
                        return PacketAction::Modify(translated);
                    }
                    return PacketAction::Forward;
                }
                return PacketAction::Forward;
            }
        }

        // TCP / UDP
        let (Some(src_port), Some(dst_port)) = (ip.src_port, ip.dst_port) else {
            return PacketAction::Forward;
        };

        if ctx.direction == inner.outbound_dir {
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
            let Some(wan_port) = get_or_insert_mapping(&mut inner, flow, now) else {
                return PacketAction::Drop;
            };
            let rewritten = rewrite_ipv4_nat(
                ctx.frame,
                ip.ihl_bytes,
                ip.protocol,
                true,
                ip.src_ip,
                src_port,
                wan_ip,
                wan_port,
                more_fragments,
            );
            PacketAction::Modify(rewritten)
        } else {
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
                inner.wan_ip,
                dst_port,
                flow.lan_ip,
                flow.lan_port,
                more_fragments,
            );
            PacketAction::Modify(rewritten)
        }
    }
}

fn get_or_insert_mapping(inner: &mut NatInner, flow: FlowKey, now: Instant) -> Option<u16> {
    if let Some(m) = inner.forward.get_mut(&flow) {
        m.last_seen = now;
        m.packets += 1;
        return Some(m.wan_port);
    }
    let port = allocate_port(inner, flow.proto, flow.remote_ip, flow.remote_port)?;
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
            proto: flow.proto,
            wan_port: port,
            remote_ip: flow.remote_ip,
            remote_port: flow.remote_port,
        },
        flow,
    );
    Some(port)
}

fn translate_inbound_icmp_error(
    inner: &mut NatInner,
    frame: &[u8],
    outer_ihl: usize,
    ip_end: usize,
    now: Instant,
) -> Option<Vec<u8>> {
    let icmp_start = ETH_HDR_LEN + outer_ihl;
    let quoted_ip_start = icmp_start + 8;
    if ip_end < quoted_ip_start + 20 || (frame[quoted_ip_start] >> 4) != 4 {
        return None;
    }
    let quoted_ihl = ((frame[quoted_ip_start] & 0x0f) as usize) * 4;
    if quoted_ihl < 20 || ip_end < quoted_ip_start + quoted_ihl + 4 {
        return None;
    }
    let quoted_src_ip = Ipv4Addr::new(
        frame[quoted_ip_start + 12],
        frame[quoted_ip_start + 13],
        frame[quoted_ip_start + 14],
        frame[quoted_ip_start + 15],
    );
    if quoted_src_ip != inner.wan_ip {
        return None;
    }
    let quoted_dst_ip = Ipv4Addr::new(
        frame[quoted_ip_start + 16],
        frame[quoted_ip_start + 17],
        frame[quoted_ip_start + 18],
        frame[quoted_ip_start + 19],
    );
    let quoted_proto = frame[quoted_ip_start + 9];
    let quoted_l4 = quoted_ip_start + quoted_ihl;

    let rev = match quoted_proto {
        PROTO_TCP | PROTO_UDP => {
            let wan_port = u16::from_be_bytes([frame[quoted_l4], frame[quoted_l4 + 1]]);
            let remote_port = u16::from_be_bytes([frame[quoted_l4 + 2], frame[quoted_l4 + 3]]);
            ReverseKey {
                proto: quoted_proto,
                wan_port,
                remote_ip: quoted_dst_ip,
                remote_port,
            }
        }
        PROTO_ICMP if ip_end >= quoted_l4 + 6 && frame[quoted_l4] == 8 => {
            let wan_id = u16::from_be_bytes([frame[quoted_l4 + 4], frame[quoted_l4 + 5]]);
            ReverseKey {
                proto: PROTO_ICMP,
                wan_port: wan_id,
                remote_ip: quoted_dst_ip,
                remote_port: 0,
            }
        }
        _ => return None,
    };

    let &flow = inner.reverse.get(&rev)?;
    if let Some(m) = inner.forward.get_mut(&flow) {
        m.last_seen = now;
        m.packets += 1;
    }

    let mut out = frame.to_vec();
    // 1. Rewrite outer IPv4 destination (wan_ip -> flow.lan_ip) and recompute outer IPv4 checksum.
    out[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20].copy_from_slice(&flow.lan_ip.octets());
    out[ETH_HDR_LEN + 10..ETH_HDR_LEN + 12].copy_from_slice(&[0, 0]);
    let outer_ck = internet_checksum(&out[ETH_HDR_LEN..icmp_start]);
    out[ETH_HDR_LEN + 10..ETH_HDR_LEN + 12].copy_from_slice(&outer_ck.to_be_bytes());

    // 2. Rewrite quoted inner IPv4 source (wan_ip -> flow.lan_ip) and recompute inner IPv4 checksum.
    out[quoted_ip_start + 12..quoted_ip_start + 16].copy_from_slice(&flow.lan_ip.octets());
    out[quoted_ip_start + 10..quoted_ip_start + 12].copy_from_slice(&[0, 0]);
    let inner_ck = internet_checksum(&out[quoted_ip_start..quoted_l4]);
    out[quoted_ip_start + 10..quoted_ip_start + 12].copy_from_slice(&inner_ck.to_be_bytes());

    // 3. Rewrite quoted inner L4 source port or ICMP Echo ID.
    match quoted_proto {
        PROTO_TCP | PROTO_UDP => {
            out[quoted_l4..quoted_l4 + 2].copy_from_slice(&flow.lan_port.to_be_bytes());
        }
        PROTO_ICMP => {
            out[quoted_l4 + 4..quoted_l4 + 6].copy_from_slice(&flow.lan_port.to_be_bytes());
        }
        _ => {}
    }

    // 4. Recompute outer ICMP checksum across the full ICMP payload.
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&[0, 0]);
    let icmp_ck = internet_checksum(&out[icmp_start..ip_end]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_ck.to_be_bytes());
    Some(out)
}

fn evict_expired(inner: &mut NatInner, now: Instant) {
    if inner.evict_after.is_none_or(|t| now < t) {
        return;
    }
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
    // `last_seen` only moves forward and later mappings start at `now` or after, so nothing
    // expires before the oldest remaining mapping does.
    let oldest = inner.forward.values().map(|m| m.last_seen).min();
    inner.evict_after = oldest.unwrap_or(now).checked_add(timeout);
}

fn allocate_port(
    inner: &mut NatInner,
    proto: u8,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<u16> {
    let span = (inner.port_max as usize).saturating_sub(inner.port_min as usize) + 1;
    for _ in 0..span {
        let candidate = inner.next_port;
        inner.next_port = if inner.next_port >= inner.port_max {
            inner.port_min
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
            return Some(candidate);
        }
    }
    None
}

fn rewrite_ipv4_addr_only(frame: &[u8], ihl: usize, is_src: bool, new_ip: Ipv4Addr) -> Vec<u8> {
    let mut out = frame.to_vec();
    let ip_start = ETH_HDR_LEN;
    let l4_start = ip_start + ihl;
    if is_src {
        out[ip_start + 12..ip_start + 16].copy_from_slice(&new_ip.octets());
    } else {
        out[ip_start + 16..ip_start + 20].copy_from_slice(&new_ip.octets());
    }
    out[ip_start + 10..ip_start + 12].copy_from_slice(&[0, 0]);
    let ip_ck = internet_checksum(&out[ip_start..l4_start]);
    out[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn rewrite_ipv4_nat(
    frame: &[u8],
    ihl: usize,
    proto: u8,
    is_src: bool,
    old_ip: Ipv4Addr,
    old_port: u16,
    new_ip: Ipv4Addr,
    new_port: u16,
    is_first_fragment: bool,
) -> Vec<u8> {
    let mut out = rewrite_ipv4_addr_only(frame, ihl, is_src, new_ip);
    let ip_start = ETH_HDR_LEN;
    let total_len = u16::from_be_bytes([out[ip_start + 2], out[ip_start + 3]]) as usize;
    let ip_end = (ip_start + total_len).min(out.len());
    let l4_start = ip_start + ihl;

    match proto {
        PROTO_TCP if ip_end >= l4_start + 20 => {
            let port_off = if is_src { l4_start } else { l4_start + 2 };
            out[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
            let ck = if is_first_fragment {
                let old_ck = u16::from_be_bytes([out[l4_start + 16], out[l4_start + 17]]);
                incremental_checksum_ip_port(old_ck, old_ip, old_port, new_ip, new_port, false)
            } else {
                out[l4_start + 16..l4_start + 18].copy_from_slice(&[0, 0]);
                l4_checksum(
                    &out[ip_start + 12..ip_start + 20],
                    PROTO_TCP,
                    &out[l4_start..ip_end],
                )
            };
            out[l4_start + 16..l4_start + 18].copy_from_slice(&ck.to_be_bytes());
        }
        PROTO_UDP if ip_end >= l4_start + 8 => {
            let port_off = if is_src { l4_start } else { l4_start + 2 };
            out[port_off..port_off + 2].copy_from_slice(&new_port.to_be_bytes());
            let orig_ck = u16::from_be_bytes([out[l4_start + 6], out[l4_start + 7]]);
            let ck = if is_first_fragment {
                if orig_ck == 0 {
                    0
                } else {
                    incremental_checksum_ip_port(orig_ck, old_ip, old_port, new_ip, new_port, true)
                }
            } else {
                out[l4_start + 6..l4_start + 8].copy_from_slice(&[0, 0]);
                let computed = l4_checksum(
                    &out[ip_start + 12..ip_start + 20],
                    PROTO_UDP,
                    &out[l4_start..ip_end],
                );
                if computed == 0 { 0xffff } else { computed }
            };
            out[l4_start + 6..l4_start + 8].copy_from_slice(&ck.to_be_bytes());
        }
        PROTO_ICMP if ip_end >= l4_start + 8 => {
            out[l4_start + 4..l4_start + 6].copy_from_slice(&new_port.to_be_bytes());
            let ck = if is_first_fragment {
                let old_ck = u16::from_be_bytes([out[l4_start + 2], out[l4_start + 3]]);
                // Store negative zero: a message whose words are all zero after the rewrite
                // only verifies with 0xffff, and 0xffff verifies wherever 0 does.
                match incremental_checksum_u16(old_ck, old_port, new_port) {
                    0 => 0xffff,
                    ck => ck,
                }
            } else {
                out[l4_start + 2..l4_start + 4].copy_from_slice(&[0, 0]);
                internet_checksum(&out[l4_start..ip_end])
            };
            out[l4_start + 2..l4_start + 4].copy_from_slice(&ck.to_be_bytes());
        }
        _ => {}
    }
    out
}

/// RFC 1624 incremental 16-bit one's complement checksum update for IPv4 + L4 port changes.
fn incremental_checksum_ip_port(
    old_check: u16,
    old_ip: Ipv4Addr,
    old_port: u16,
    new_ip: Ipv4Addr,
    new_port: u16,
    udp_zero_is_ffff: bool,
) -> u16 {
    let o = old_ip.octets();
    let n = new_ip.octets();
    let mut ck = incremental_checksum_u16(
        old_check,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([n[0], n[1]]),
    );
    ck = incremental_checksum_u16(
        ck,
        u16::from_be_bytes([o[2], o[3]]),
        u16::from_be_bytes([n[2], n[3]]),
    );
    ck = incremental_checksum_u16(ck, old_port, new_port);
    if udp_zero_is_ffff && ck == 0 {
        0xffff
    } else {
        ck
    }
}

fn incremental_checksum_u16(old_check: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = (!old_check as u32) + (!old_word as u32) + (new_word as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_frame(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        flags_frag: u16,
        l4: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + l4.len()) as u16;
        let mut frame = Vec::with_capacity(ETH_HDR_LEN + total_len as usize);
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&ETH_IP.to_be_bytes());
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&0x1234u16.to_be_bytes());
        frame.extend_from_slice(&flags_frag.to_be_bytes());
        frame.push(64);
        frame.push(proto);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&src_ip.octets());
        frame.extend_from_slice(&dst_ip.octets());
        let ip_ck = internet_checksum(&frame[ETH_HDR_LEN..ETH_HDR_LEN + 20]);
        frame[ETH_HDR_LEN + 10..ETH_HDR_LEN + 12].copy_from_slice(&ip_ck.to_be_bytes());
        frame.extend_from_slice(l4);
        frame
    }

    fn run_ctx(nat: &NatTable, dir: Direction, frame: &[u8]) -> PacketAction {
        let ipv4 = parse_ipv4(frame);
        let ctx = PacketContext {
            cable: "wan",
            direction: dir,
            src_node: "router",
            dst_node: "server",
            ethertype: ETH_IP,
            frame,
            ipv4,
        };
        nat.process(&ctx)
    }

    #[test]
    fn eviction_follows_the_oldest_mapping_and_a_shortened_timeout() {
        let nat = NatTable::new_standalone(
            Ipv4Addr::new(198, 51, 100, 1),
            Direction::AtoB,
            50_000,
            50_010,
        );
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let see = |lan_port: u16, now: Instant| {
            let flow = FlowKey {
                proto: PROTO_UDP,
                lan_ip: Ipv4Addr::new(10, 0, 0, 2),
                lan_port,
                remote_ip: Ipv4Addr::new(198, 51, 100, 2),
                remote_port: 53,
            };
            let mut inner = nat.inner.lock().unwrap();
            evict_expired(&mut inner, now);
            get_or_insert_mapping(&mut inner, flow, now).unwrap();
            let mut live: Vec<u16> = inner.forward.keys().map(|k| k.lan_port).collect();
            assert_eq!(inner.reverse.len(), live.len());
            live.sort_unstable();
            live
        };

        // A scan of the empty table must not hide mappings that are inserted after it.
        assert_eq!(see(1, at(1)), [1]);
        assert_eq!(see(2, at(31)), [1, 2]);
        assert_eq!(see(3, at(60)), [1, 2, 3]);
        assert_eq!(see(3, at(61)), [2, 3], "flow 1 idle for exactly 60 s");
        // Traffic on flow 2 postpones its expiry past the cached instant.
        assert_eq!(see(2, at(80)), [2, 3]);
        assert_eq!(see(4, at(100)), [2, 3, 4]);
        assert_eq!(see(4, at(121)), [2, 4]);

        // Shortening the timeout with live flows takes effect on the next look.
        nat.set_idle_timeout(Duration::MAX);
        assert_eq!(see(4, at(1_000_000)), [2, 4]);
        nat.set_idle_timeout(Duration::from_secs(10));
        assert_eq!(see(5, at(1_000_005)), [4, 5]);
        nat.set_idle_timeout(Duration::ZERO);
        assert_eq!(see(6, at(1_000_006)), [6]);
    }

    #[test]
    fn icmp_echo_roundtrip_and_pmtud_error_translation() {
        let wan_ip = Ipv4Addr::new(10, 20, 0, 1);
        let lan_ip = Ipv4Addr::new(10, 10, 0, 2);
        let srv_ip = Ipv4Addr::new(10, 20, 0, 2);
        let nat = NatTable::new_standalone(wan_ip, Direction::AtoB, 40_000, 40_005);

        // 1. Outbound ICMP Echo Request with ID=0x1234 (different from 40000!)
        let mut echo_req = vec![8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g'];
        let ck = internet_checksum(&echo_req);
        echo_req[2..4].copy_from_slice(&ck.to_be_bytes());
        let out_frame = build_ipv4_frame(lan_ip, srv_ip, PROTO_ICMP, 0x4000, &echo_req);

        let PacketAction::Modify(nat_req) = run_ctx(&nat, Direction::AtoB, &out_frame) else {
            panic!("expected outbound Echo Request to be modified");
        };
        assert_eq!(parse_ipv4(&nat_req).unwrap().src_ip, wan_ip);
        assert_eq!(
            internet_checksum(&nat_req[ETH_HDR_LEN..ETH_HDR_LEN + 20]),
            0
        );
        assert_eq!(internet_checksum(&nat_req[ETH_HDR_LEN + 20..]), 0);
        let mapped_id = u16::from_be_bytes([nat_req[ETH_HDR_LEN + 24], nat_req[ETH_HDR_LEN + 25]]);
        assert_eq!(mapped_id, 40_000);

        // 2. Inbound ICMP Echo Reply with mapped ID=40000 restores LAN IP + ID=0x1234
        let mut echo_rep = vec![0, 0, 0, 0];
        echo_rep.extend_from_slice(&mapped_id.to_be_bytes());
        echo_rep.extend_from_slice(&[0x00, 0x01, b'p', b'i', b'n', b'g']);
        let rep_ck = internet_checksum(&echo_rep);
        echo_rep[2..4].copy_from_slice(&rep_ck.to_be_bytes());
        let in_frame = build_ipv4_frame(srv_ip, wan_ip, PROTO_ICMP, 0, &echo_rep);

        let PacketAction::Modify(restored) = run_ctx(&nat, Direction::BtoA, &in_frame) else {
            panic!("expected inbound Echo Reply to match conntrack");
        };
        assert_eq!(parse_ipv4(&restored).unwrap().dst_ip, lan_ip);
        assert_eq!(
            u16::from_be_bytes([restored[ETH_HDR_LEN + 24], restored[ETH_HDR_LEN + 25]]),
            0x1234
        );
        assert_eq!(internet_checksum(&restored[ETH_HDR_LEN + 20..]), 0);

        // 3. Inbound PMTUD ICMP Type 3 Code 4 quoting `nat_req` translates both outer and inner IPs
        let pmtud =
            crate::packet::build_icmp_frag_needed(&nat_req, [0x02, 0, 0, 0, 0, 9], srv_ip, 700)
                .unwrap();
        let PacketAction::Modify(pmtud_lan) = run_ctx(&nat, Direction::BtoA, &pmtud) else {
            panic!("expected PMTUD error quoting NAT session to be translated");
        };
        assert_eq!(parse_ipv4(&pmtud_lan).unwrap().dst_ip, lan_ip);
        assert_eq!(
            internet_checksum(&pmtud_lan[ETH_HDR_LEN..ETH_HDR_LEN + 20]),
            0
        );
        assert_eq!(internet_checksum(&pmtud_lan[ETH_HDR_LEN + 20..]), 0);
        let quoted_off = ETH_HDR_LEN + 20 + 8;
        assert_eq!(
            &pmtud_lan[quoted_off + 12..quoted_off + 16],
            &lan_ip.octets()
        );
        assert_eq!(
            u16::from_be_bytes([pmtud_lan[quoted_off + 24], pmtud_lan[quoted_off + 25]]),
            0x1234
        );
    }

    #[test]
    fn port_exhaustion_preserves_bijection_and_drops_overflow() {
        let wan_ip = Ipv4Addr::new(10, 20, 0, 1);
        let srv_ip = Ipv4Addr::new(10, 20, 0, 2);
        let nat = NatTable::new_standalone(wan_ip, Direction::AtoB, 50_000, 50_002); // 3 ports: 50000..=50002

        for i in 0..4u16 {
            let mut udp = vec![0u8; 8];
            udp[0..2].copy_from_slice(&(10_000 + i).to_be_bytes());
            udp[2..4].copy_from_slice(&8080u16.to_be_bytes());
            udp[4..6].copy_from_slice(&8u16.to_be_bytes());
            let pkt = build_ipv4_frame(Ipv4Addr::new(10, 10, 0, 2), srv_ip, PROTO_UDP, 0, &udp);
            let act = run_ctx(&nat, Direction::AtoB, &pkt);
            if i < 3 {
                assert!(matches!(act, PacketAction::Modify(_)));
            } else {
                assert!(matches!(act, PacketAction::Drop));
            }
            let guard = nat.inner.lock().unwrap();
            assert_eq!(guard.forward.len(), guard.reverse.len());
            assert_eq!(guard.forward.len(), (i as usize + 1).min(3));
        }
    }

    #[test]
    fn tcp_and_udp_roundtrip_flush_eviction_and_zero_checksum_normalization() {
        let lan_ip = Ipv4Addr::new(10, 10, 0, 2);
        let wan_ip = Ipv4Addr::new(10, 20, 0, 1);
        let srv_ip = Ipv4Addr::new(10, 20, 0, 2);
        let nat = NatTable::new_standalone(wan_ip, Direction::AtoB, 45_000, 45_010);

        // TCP SYN outbound -> SYN-ACK inbound
        let mut tcp = vec![0u8; 24];
        tcp[0..2].copy_from_slice(&54321u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02; // SYN
        tcp[20..24].copy_from_slice(b"data");
        let syn = build_ipv4_frame(lan_ip, srv_ip, PROTO_TCP, 0x4000, &tcp);
        let PacketAction::Modify(syn_wan) = run_ctx(&nat, Direction::AtoB, &syn) else {
            panic!("expected TCP SYN to be NATted");
        };
        let parsed_wan = parse_ipv4(&syn_wan).unwrap();
        assert_eq!(parsed_wan.src_ip, wan_ip);
        assert_eq!(parsed_wan.src_port, Some(45_000));
        assert_eq!(
            internet_checksum(&syn_wan[ETH_HDR_LEN..ETH_HDR_LEN + 20]),
            0
        );
        assert_eq!(
            l4_checksum(
                &syn_wan[ETH_HDR_LEN + 12..ETH_HDR_LEN + 20],
                PROTO_TCP,
                &syn_wan[ETH_HDR_LEN + 20..]
            ),
            0
        );

        let mut syn_ack_l4 = vec![0u8; 20];
        syn_ack_l4[0..2].copy_from_slice(&443u16.to_be_bytes());
        syn_ack_l4[2..4].copy_from_slice(&45_000u16.to_be_bytes());
        syn_ack_l4[12] = 0x50;
        syn_ack_l4[13] = 0x12;
        let syn_ack = build_ipv4_frame(srv_ip, wan_ip, PROTO_TCP, 0x4000, &syn_ack_l4);
        let PacketAction::Modify(syn_ack_lan) = run_ctx(&nat, Direction::BtoA, &syn_ack) else {
            panic!("expected inbound SYN-ACK to restore LAN destination");
        };
        let parsed_lan = parse_ipv4(&syn_ack_lan).unwrap();
        assert_eq!(parsed_lan.dst_ip, lan_ip);
        assert_eq!(parsed_lan.dst_port, Some(54321));
        assert_eq!(nat.entries().len(), 1);
        assert_eq!(nat.entries()[0].packets, 2);

        // Flush conntrack -> subsequent inbound frame is dropped as unmapped
        nat.flush_conntrack();
        assert!(nat.entries().is_empty());
        assert!(matches!(
            run_ctx(&nat, Direction::BtoA, &syn_ack),
            PacketAction::Drop
        ));
        assert_eq!(nat.dropped_unmapped(), 1);

        // UDP checksum 0x0000 -> 0xffff normalization: search a 2-byte payload word that makes raw sum 0xffff
        let mut found_ffff = false;
        for word in 0..=u16::MAX {
            let mut udp = vec![0u8; 10];
            udp[0..2].copy_from_slice(&12000u16.to_be_bytes());
            udp[2..4].copy_from_slice(&53u16.to_be_bytes());
            udp[4..6].copy_from_slice(&10u16.to_be_bytes());
            udp[8..10].copy_from_slice(&word.to_be_bytes());
            let mut probe_ips = [0u8; 8];
            probe_ips[0..4].copy_from_slice(&wan_ip.octets());
            probe_ips[4..8].copy_from_slice(&srv_ip.octets());
            let mut mapped_udp = udp.clone();
            mapped_udp[0..2].copy_from_slice(&45_001u16.to_be_bytes());
            if l4_checksum(&probe_ips, PROTO_UDP, &mapped_udp) == 0 {
                let pkt = build_ipv4_frame(lan_ip, srv_ip, PROTO_UDP, 0, &udp);
                let PacketAction::Modify(out) = run_ctx(&nat, Direction::AtoB, &pkt) else {
                    panic!("expected UDP Modify");
                };
                assert_eq!(
                    u16::from_be_bytes([out[ETH_HDR_LEN + 26], out[ETH_HDR_LEN + 27]]),
                    0xffff
                );
                found_ffff = true;
                break;
            }
        }
        assert!(
            found_ffff,
            "expected to hit UDP 0x0000 -> 0xffff checksum case"
        );

        // Idle eviction clears both forward and reverse maps
        nat.set_idle_timeout(Duration::ZERO);
        assert!(nat.entries().is_empty());
        let guard = nat.inner.lock().unwrap();
        assert!(guard.forward.is_empty() && guard.reverse.is_empty());
    }

    #[test]
    fn fragmented_udp_preserves_reassembled_checksum_and_payload_bytes() {
        let lan_ip = Ipv4Addr::new(10, 10, 0, 2);
        let wan_ip = Ipv4Addr::new(10, 20, 0, 1);
        let srv_ip = Ipv4Addr::new(10, 20, 0, 2);
        let nat = NatTable::new_standalone(wan_ip, Direction::AtoB, 46_000, 46_005);

        // Build a full 16-byte UDP datagram (8-byte header + 8-byte payload) split into 2 IPv4 fragments:
        // Fragment 0: MF=1, offset=0, 8 bytes (UDP header only)
        // Fragment 1: MF=0, offset=1 (8 bytes), 8 bytes payload (resembles port numbers to detect corruption!)
        let payload = [0x1f, 0x90, 0x00, 0x50, 0xde, 0xad, 0xbe, 0xef];
        let mut full_udp = Vec::with_capacity(16);
        full_udp.extend_from_slice(&33333u16.to_be_bytes());
        full_udp.extend_from_slice(&9999u16.to_be_bytes());
        full_udp.extend_from_slice(&16u16.to_be_bytes());
        full_udp.extend_from_slice(&[0, 0]);
        full_udp.extend_from_slice(&payload);
        let mut orig_ips = [0u8; 8];
        orig_ips[0..4].copy_from_slice(&lan_ip.octets());
        orig_ips[4..8].copy_from_slice(&srv_ip.octets());
        let orig_ck = l4_checksum(&orig_ips, PROTO_UDP, &full_udp);
        let orig_ck = if orig_ck == 0 { 0xffff } else { orig_ck };
        full_udp[6..8].copy_from_slice(&orig_ck.to_be_bytes());

        let frag0 = build_ipv4_frame(lan_ip, srv_ip, PROTO_UDP, 0x2000, &full_udp[..8]);
        let frag1 = build_ipv4_frame(lan_ip, srv_ip, PROTO_UDP, 0x0001, &full_udp[8..]);

        let PacketAction::Modify(nat_frag0) = run_ctx(&nat, Direction::AtoB, &frag0) else {
            panic!("frag0 modified");
        };
        let PacketAction::Modify(nat_frag1) = run_ctx(&nat, Direction::AtoB, &frag1) else {
            panic!("frag1 modified");
        };

        // Payload of fragment 1 must be byte-identical!
        assert_eq!(&nat_frag1[ETH_HDR_LEN + 20..], &payload);

        // Reassemble translated fragments and verify full UDP checksum == 0!
        let mut reassembled = Vec::with_capacity(16);
        reassembled.extend_from_slice(&nat_frag0[ETH_HDR_LEN + 20..]);
        reassembled.extend_from_slice(&nat_frag1[ETH_HDR_LEN + 20..]);
        assert_eq!(
            l4_checksum(
                &nat_frag0[ETH_HDR_LEN + 12..ETH_HDR_LEN + 20],
                PROTO_UDP,
                &reassembled
            ),
            0
        );
    }

    #[test]
    fn icmp_identifier_update_stores_negative_zero_for_an_all_zero_message() {
        // First fragment of an Echo Reply whose restored identifier, sequence number, and
        // payload are all zero: only 0xffff verifies (proofs/WirebenchProofs/Checksum.lean).
        let wan_id = 40_000u16;
        let mut reply = vec![0u8; 8];
        reply[4..6].copy_from_slice(&wan_id.to_be_bytes());
        let ck = internet_checksum(&reply);
        reply[2..4].copy_from_slice(&ck.to_be_bytes());
        let frame = build_ipv4_frame(
            Ipv4Addr::new(10, 20, 0, 2),
            Ipv4Addr::new(10, 20, 0, 1),
            PROTO_ICMP,
            0x2000,
            &reply,
        );
        let restored = rewrite_ipv4_nat(
            &frame,
            20,
            PROTO_ICMP,
            false,
            Ipv4Addr::new(10, 20, 0, 1),
            wan_id,
            Ipv4Addr::new(10, 10, 0, 2),
            0,
            true,
        );
        let icmp = &restored[ETH_HDR_LEN + 20..];
        assert_eq!(&icmp[2..4], &[0xff, 0xff]);
        assert_eq!(internet_checksum(icmp), 0);
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn l4_segment(proto: u8, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
            let mut l4 = Vec::new();
            l4.extend_from_slice(&src_port.to_be_bytes());
            l4.extend_from_slice(&dst_port.to_be_bytes());
            if proto == PROTO_TCP {
                l4.extend_from_slice(&[0; 8]);
                l4.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
            } else {
                l4.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
                l4.extend_from_slice(&[0, 0]);
            }
            l4.extend_from_slice(payload);
            l4
        }

        fn checksummed_frame(
            proto: u8,
            src: (Ipv4Addr, u16),
            dst: (Ipv4Addr, u16),
            payload: &[u8],
        ) -> Vec<u8> {
            let mut l4 = l4_segment(proto, src.1, dst.1, payload);
            let mut ips = src.0.octets().to_vec();
            ips.extend_from_slice(&dst.0.octets());
            let ck_off = if proto == PROTO_TCP { 16 } else { 6 };
            let ck = match l4_checksum(&ips, proto, &l4) {
                0 if proto == PROTO_UDP => 0xffff,
                ck => ck,
            };
            l4[ck_off..ck_off + 2].copy_from_slice(&ck.to_be_bytes());
            build_ipv4_frame(src.0, dst.0, proto, 0x4000, &l4)
        }

        fn checksums_verify(frame: &[u8], proto: u8) -> bool {
            let ip = &frame[ETH_HDR_LEN..];
            internet_checksum(&ip[..20]) == 0 && l4_checksum(&ip[12..20], proto, &ip[20..]) == 0
        }

        fn lan_host() -> impl Strategy<Value = Ipv4Addr> {
            (1u8..=254).prop_map(|host| Ipv4Addr::new(10, 10, 0, host))
        }

        proptest! {
            /// Outbound translation followed by the matching reply restores the LAN endpoint,
            /// and every rewritten frame still carries valid IPv4 and L4 checksums.
            #[test]
            fn outbound_then_reply_restores_the_lan_endpoint(
                proto in prop_oneof![Just(PROTO_TCP), Just(PROTO_UDP)],
                lan_ip in lan_host(),
                lan_port in 1u16..,
                remote_port in 1u16..,
                request in proptest::collection::vec(any::<u8>(), 0..64),
                reply in proptest::collection::vec(any::<u8>(), 0..64),
            ) {
                let wan_ip = Ipv4Addr::new(198, 51, 100, 1);
                let remote_ip = Ipv4Addr::new(198, 51, 100, 2);
                let nat = NatTable::new_standalone(wan_ip, Direction::AtoB, 40_000, 40_009);

                let out = checksummed_frame(
                    proto, (lan_ip, lan_port), (remote_ip, remote_port), &request,
                );
                prop_assert!(checksums_verify(&out, proto));
                let PacketAction::Modify(translated) = run_ctx(&nat, Direction::AtoB, &out) else {
                    return Err(TestCaseError::fail("outbound frame was not translated"));
                };
                let seen = parse_ipv4(&translated).unwrap();
                let wan_port = seen.src_port.unwrap();
                prop_assert_eq!(seen.src_ip, wan_ip);
                prop_assert_eq!((seen.dst_ip, seen.dst_port), (remote_ip, Some(remote_port)));
                prop_assert!((40_000..=40_009).contains(&wan_port));
                prop_assert!(checksums_verify(&translated, proto));
                prop_assert!(translated.ends_with(&request));
                prop_assert_eq!(translated.len(), out.len());

                let back = checksummed_frame(
                    proto, (remote_ip, remote_port), (wan_ip, wan_port), &reply,
                );
                let PacketAction::Modify(restored) = run_ctx(&nat, Direction::BtoA, &back) else {
                    return Err(TestCaseError::fail("reply did not match conntrack"));
                };
                let seen = parse_ipv4(&restored).unwrap();
                prop_assert_eq!((seen.dst_ip, seen.dst_port), (lan_ip, Some(lan_port)));
                prop_assert_eq!((seen.src_ip, seen.src_port), (remote_ip, Some(remote_port)));
                prop_assert!(checksums_verify(&restored, proto));

                let entries = nat.entries();
                prop_assert_eq!(entries.len(), 1);
                prop_assert_eq!(entries[0].packets, 2);
            }

            /// Distinct LAN flows to one remote endpoint never share a WAN port, each reply
            /// reaches the flow that owns its port, and flows beyond the port range are refused.
            #[test]
            fn conntrack_mapping_is_a_bijection_within_the_port_range(
                flows in proptest::collection::hash_set((lan_host(), 1u16..), 1..12),
            ) {
                let wan_ip = Ipv4Addr::new(198, 51, 100, 1);
                let remote = (Ipv4Addr::new(198, 51, 100, 2), 443u16);
                let nat = NatTable::new_standalone(wan_ip, Direction::AtoB, 50_000, 50_007);

                let mut owners: HashMap<u16, (Ipv4Addr, u16)> = HashMap::new();
                for &flow in &flows {
                    let out = checksummed_frame(PROTO_UDP, flow, remote, b"x");
                    match run_ctx(&nat, Direction::AtoB, &out) {
                        PacketAction::Modify(translated) => {
                            let wan_port = parse_ipv4(&translated).unwrap().src_port.unwrap();
                            prop_assert!((50_000..=50_007).contains(&wan_port));
                            prop_assert!(owners.insert(wan_port, flow).is_none());
                        }
                        PacketAction::Drop => prop_assert_eq!(owners.len(), 8),
                        _ => return Err(TestCaseError::fail("unexpected NAT action")),
                    }
                }
                prop_assert_eq!(owners.len(), flows.len().min(8));
                prop_assert_eq!(nat.entries().len(), owners.len());

                for (&wan_port, &flow) in &owners {
                    let back = checksummed_frame(PROTO_UDP, remote, (wan_ip, wan_port), b"y");
                    let PacketAction::Modify(restored) = run_ctx(&nat, Direction::BtoA, &back)
                    else {
                        return Err(TestCaseError::fail("reply did not match conntrack"));
                    };
                    let seen = parse_ipv4(&restored).unwrap();
                    prop_assert_eq!((seen.dst_ip, seen.dst_port.unwrap()), flow);
                }
            }
        }
    }
}

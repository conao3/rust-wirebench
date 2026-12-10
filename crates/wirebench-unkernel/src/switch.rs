//! Pure-Rust virtual Layer-2 Ethernet switch (`switch0`) for multi-VM `unkernel-rs` labs.
//!
//! Connects 2+ Wasmtime Linux VMs over an in-process learning L2 Ethernet switch with:
//! - Automatic MAC address learning, unicast forwarding, and broadcast/unknown-unicast flooding.
//! - Real-time chaos/fault injection per port: `cut_link`, `reconnect_link`, `set_drop_rate`,
//!   and `set_delay_ms`.
//! - Optional zero-dependency **PCAPng** packet capture (Wireshark-compatible) recording every
//!   Ethernet frame traversing the switch with microsecond timestamps and source-port annotations.
//! - Optional per-port NAT uplink ([`NetStack`]) so nodes can talk to each other over L2/L3
//!   **and** optionally reach the internet with full VMI / TLS inspection.

use crate::limits::FrameQueue;
use crate::net::{
    ETH_ARP, ETH_IP, GW_IP, GW_MAC, MASK_IP, NET_IP, NetDevice, NetStack, build_switch_dhcp_reply,
};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs::File;
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type RaiseIrqFn = Arc<dyn Fn() + Send + Sync>;
type ScheduledFrame = (Instant, u64, usize, Vec<u8>);
const MAX_DELAYED_FRAMES: usize = 1024;

/// Attachment parameters passed via [`crate::VmConfig::switch`] to wire a VM onto a [`VirtualSwitch`].
#[derive(Clone)]
pub struct SwitchAttachment {
    pub switch: Arc<VirtualSwitch>,
    pub node_name: String,
    pub mac: [u8; 6],
    pub ip: [u8; 4],
}

impl std::fmt::Debug for SwitchAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwitchAttachment")
            .field("switch", &self.switch.name())
            .field("node_name", &self.node_name)
            .field("mac", &format_mac(self.mac))
            .field("ip", &Ipv4Addr::from(self.ip))
            .finish()
    }
}

/// Live statistics for a single switch port.
#[derive(Debug, Clone, Serialize)]
pub struct SwitchPortStats {
    pub port_id: usize,
    pub node: String,
    pub mac: String,
    pub ip: String,
    pub link_up: bool,
    pub drop_pct: u8,
    pub delay_ms: u64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub dropped_frames: u64,
    pub has_uplink: bool,
}

/// One learned entry in the switch's L2 MAC forwarding table.
#[derive(Debug, Clone, Serialize)]
pub struct MacTableEntry {
    pub mac: String,
    pub port_id: usize,
    pub node: String,
}

struct PortInner {
    port_id: usize,
    node: String,
    mac: [u8; 6],
    ip: [u8; 4],
    rx_queue: FrameQueue,
    raise_irq: RaiseIrqFn,
    uplink: Option<Arc<NetStack>>,
    link_up: bool,
    drop_pct: u8,
    delay_ms: u64,
    tx_frames: u64,
    rx_frames: u64,
    dropped_frames: u64,
    closed: bool,
}

struct SwitchInner {
    ports: Vec<PortInner>,
    mac_table: HashMap<[u8; 6], (usize, Instant)>,
    pcap: Option<PcapNgWriter>,
}

#[derive(Default)]
struct DelayedFrames {
    pending: Mutex<DelayState>,
    wake: Condvar,
}

#[derive(Default)]
struct DelayState {
    frames: BinaryHeap<Reverse<ScheduledFrame>>,
    bytes: usize,
    sequence: u64,
    started: bool,
    stopped: bool,
}

impl DelayedFrames {
    fn next_frame(&self) -> Option<ScheduledFrame> {
        let mut pending = self.pending.lock().unwrap();
        while !pending.stopped {
            let Some(Reverse((due, ..))) = pending.frames.peek() else {
                pending = self.wake.wait(pending).unwrap();
                continue;
            };
            let wait = due.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                let Reverse(frame) = pending.frames.pop()?;
                pending.bytes -= frame.3.len();
                return Some(frame);
            }
            let (state, _) = self
                .wake
                .wait_timeout(pending, wait.min(Duration::from_secs(60)))
                .unwrap();
            pending = state;
        }
        None
    }
}

/// In-process learning Layer-2 Ethernet switch linking multiple `unkernel-rs` VMs.
pub struct VirtualSwitch {
    name: String,
    inner: Mutex<SwitchInner>,
    queued_bytes: AtomicU64,
    total_frames: AtomicU64,
    prng_state: AtomicU64,
    delayed: Arc<DelayedFrames>,
}

impl Drop for VirtualSwitch {
    fn drop(&mut self) {
        let mut pending = self.delayed.pending.lock().unwrap();
        pending.stopped = true;
        self.delayed.wake.notify_one();
    }
}

impl VirtualSwitch {
    /// Create a new virtual L2 Ethernet switch (e.g. `"switch0"`).
    pub fn new(name: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            inner: Mutex::new(SwitchInner {
                ports: Vec::new(),
                mac_table: HashMap::new(),
                pcap: None,
            }),
            queued_bytes: AtomicU64::new(0),
            total_frames: AtomicU64::new(0),
            prng_state: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
            delayed: Arc::new(DelayedFrames::default()),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Attach a pre-opened host file for Wireshark-compatible PCAPng capture of all L2 frames.
    pub fn attach_pcap(&self, file: File) -> std::io::Result<()> {
        let writer = PcapNgWriter::new(file, &self.name)?;
        self.inner.lock().unwrap().pcap = Some(writer);
        Ok(())
    }

    /// Register a VM port on this switch and return a [`NetDevice`] handle for the guest NIC.
    pub fn add_port(
        self: &Arc<Self>,
        node_name: impl Into<String>,
        mac: [u8; 6],
        ip: [u8; 4],
        raise_irq: RaiseIrqFn,
        uplink: Option<Arc<NetStack>>,
    ) -> Arc<SwitchPort> {
        let mut inner = self.inner.lock().unwrap();
        let port_id = inner.ports.len();
        inner.ports.push(PortInner {
            port_id,
            node: node_name.into(),
            mac,
            ip,
            rx_queue: FrameQueue::default(),
            raise_irq,
            uplink,
            link_up: true,
            drop_pct: 0,
            delay_ms: 0,
            tx_frames: 0,
            rx_frames: 0,
            dropped_frames: 0,
            closed: false,
        });
        Arc::new(SwitchPort {
            switch: Arc::clone(self),
            port_id,
            mac,
        })
    }

    /// Deterministically assign a unique guest MAC (`52:54:00:00:00:XX`) and IPv4 (`10.0.2.10+idx`).
    pub fn allocate_identity(index: usize) -> ([u8; 6], [u8; 4]) {
        let octet = (10u8).saturating_add(index as u8).min(250);
        ([0x52, 0x54, 0x00, 0x00, 0x00, octet], [10, 0, 2, octet])
    }

    /// Simulate unplugging a node's Ethernet cable (drops all TX/RX frames on that port).
    pub fn cut_link(&self, node: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(p) = inner.ports.iter_mut().find(|p| p.node == node) {
            p.link_up = false;
            true
        } else {
            false
        }
    }

    /// Reconnect a previously cut port cable.
    pub fn reconnect_link(&self, node: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(p) = inner.ports.iter_mut().find(|p| p.node == node) {
            p.link_up = true;
            true
        } else {
            false
        }
    }

    /// Configure simulated packet loss (`0..=100` percent) on a node's switch port.
    pub fn set_drop_rate(&self, node: &str, pct: u8) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(p) = inner.ports.iter_mut().find(|p| p.node == node) {
            p.drop_pct = pct.min(100);
            true
        } else {
            false
        }
    }

    /// Configure simulated one-way delivery latency in milliseconds on a node's switch port.
    pub fn set_delay_ms(&self, node: &str, ms: u64) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(p) = inner.ports.iter_mut().find(|p| p.node == node) {
            p.delay_ms = ms.min(10_000);
            true
        } else {
            false
        }
    }

    /// Snapshot live per-port statistics and chaos settings.
    pub fn port_stats(&self) -> Vec<SwitchPortStats> {
        let inner = self.inner.lock().unwrap();
        inner
            .ports
            .iter()
            .map(|p| SwitchPortStats {
                port_id: p.port_id,
                node: p.node.clone(),
                mac: format_mac(p.mac),
                ip: Ipv4Addr::from(p.ip).to_string(),
                link_up: p.link_up,
                drop_pct: p.drop_pct,
                delay_ms: p.delay_ms,
                tx_frames: p.tx_frames,
                rx_frames: p.rx_frames,
                dropped_frames: p.dropped_frames,
                has_uplink: p.uplink.is_some(),
            })
            .collect()
    }

    /// Snapshot the switch's learned L2 MAC forwarding table.
    pub fn mac_table(&self) -> Vec<MacTableEntry> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<MacTableEntry> = inner
            .mac_table
            .iter()
            .filter_map(|(&mac, &(pid, seen))| {
                if seen.elapsed() >= Duration::from_secs(300) {
                    return None;
                }
                inner.ports.get(pid).map(|p| MacTableEntry {
                    mac: format_mac(mac),
                    port_id: pid,
                    node: p.node.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.port_id.cmp(&b.port_id).then_with(|| a.mac.cmp(&b.mac)));
        out
    }

    /// Total Ethernet frames switched across all ports.
    pub fn total_frames(&self) -> u64 {
        self.total_frames.load(Ordering::Relaxed)
    }

    /// Flush the PCAPng capture file (if attached).
    pub fn flush_pcap(&self) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(pcap) = inner.pcap.as_mut() {
            pcap.flush();
        }
    }

    fn should_drop(&self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        // Simple xorshift64* PRNG for deterministic-overhead chaos simulation
        let prev = self
            .prng_state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        let mut x = prev ^ (prev >> 12);
        x ^= x << 25;
        x ^= x >> 27;
        let sample = (x.wrapping_mul(0x2545_f491_4f6c_dd1d) % 100) as u8;
        sample < pct
    }

    fn enqueue(&self, port: &mut PortInner, frame: Vec<u8>) -> bool {
        // Queue mutations hold the switch lock, including receive and detach.
        let charge = frame.len() as u64 + 64;
        if self.queued_bytes.load(Ordering::Relaxed) + charge > 8 << 20
            || !port.rx_queue.push(frame)
        {
            port.dropped_frames += 1;
            return false;
        }
        self.queued_bytes.fetch_add(charge, Ordering::Relaxed);
        port.rx_frames += 1;
        true
    }

    /// Deliver an uplink NAT reply frame back into a port (recording it in PCAPng and honoring
    /// link-cut / drop / delay state).
    pub fn inject_uplink_reply(self: &Arc<Self>, port_id: usize, frame: Vec<u8>) {
        if frame.len() > 65535 {
            return;
        }
        let delivery = {
            let mut inner = self.inner.lock().unwrap();
            let SwitchInner { ports, pcap, .. } = &mut *inner;
            let Some(port) = ports.get_mut(port_id) else {
                return;
            };
            if port.closed || !port.link_up {
                port.dropped_frames += 1;
                return;
            }
            if self.should_drop(port.drop_pct) {
                port.dropped_frames += 1;
                return;
            }
            let comment = format!("uplink->{}", port.node);
            let delay_ms = port.delay_ms;
            if let Some(w) = pcap.as_mut() {
                w.write_packet(&frame, &comment);
            }
            self.total_frames.fetch_add(1, Ordering::Relaxed);
            if delay_ms == 0 {
                if !self.enqueue(port, frame) {
                    return;
                }
                Some((port.raise_irq.clone(), None))
            } else {
                Some((port.raise_irq.clone(), Some((delay_ms, frame))))
            }
        };

        if let Some((irq, delayed)) = delivery {
            if let Some((delay_ms, frame)) = delayed {
                self.schedule_delayed_delivery(port_id, delay_ms, frame);
            } else {
                (irq)();
            }
        }
    }

    fn schedule_delayed_delivery(self: &Arc<Self>, port_id: usize, delay_ms: u64, frame: Vec<u8>) {
        if !self.enqueue_delayed(port_id, Duration::from_millis(delay_ms), frame)
            && let Some(port) = self.inner.lock().unwrap().ports.get_mut(port_id)
        {
            port.dropped_frames += 1;
        }
    }

    fn enqueue_delayed(self: &Arc<Self>, port_id: usize, delay: Duration, frame: Vec<u8>) -> bool {
        let Some(due) = Instant::now().checked_add(delay) else {
            return false;
        };
        let mut pending = self.delayed.pending.lock().unwrap();
        if pending.frames.len() >= MAX_DELAYED_FRAMES || frame.len() > (4 << 20) - pending.bytes {
            return false;
        }
        if !pending.started {
            let switch = Arc::downgrade(self);
            let delayed = Arc::clone(&self.delayed);
            if std::thread::Builder::new()
                .name("unkernel-switch-delay".into())
                .spawn(move || {
                    while let Some((_, _, port_id, frame)) = delayed.next_frame() {
                        let Some(switch) = switch.upgrade() else {
                            break;
                        };
                        switch.deliver_delayed(port_id, frame);
                    }
                })
                .is_err()
            {
                return false;
            }
            pending.started = true;
        }
        pending.bytes += frame.len();
        let sequence = pending.sequence;
        pending.sequence = sequence.wrapping_add(1);
        pending
            .frames
            .push(Reverse((due, sequence, port_id, frame)));
        self.delayed.wake.notify_one();
        true
    }

    fn deliver_delayed(&self, port_id: usize, frame: Vec<u8>) {
        let irq = {
            let mut inner = self.inner.lock().unwrap();
            let Some(port) = inner.ports.get_mut(port_id) else {
                return;
            };
            if port.closed || !port.link_up {
                port.dropped_frames += 1;
                return;
            }
            if !self.enqueue(port, frame) {
                return;
            }
            port.raise_irq.clone()
        };
        (irq)();
    }

    fn forward_from_port(self: &Arc<Self>, src_port_id: usize, frame: &[u8]) {
        if !(14..=65535).contains(&frame.len()) {
            return;
        }
        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&frame[0..6]);
        src_mac.copy_from_slice(&frame[6..12]);
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);

        let mut immediate_irqs: Vec<RaiseIrqFn> = Vec::new();
        let mut delayed_deliveries: Vec<(usize, u64)> = Vec::new();
        let mut uplink_target: Option<Arc<NetStack>> = None;
        let mut local_dhcp_reply: Option<Vec<u8>> = None;

        {
            let mut inner = self.inner.lock().unwrap();
            let (src_node, src_ip, src_up, src_drop, src_uplink) =
                match inner.ports.get_mut(src_port_id) {
                    Some(p) => {
                        if p.closed {
                            return;
                        }
                        if !p.link_up || self.should_drop(p.drop_pct) {
                            p.dropped_frames += 1;
                            return;
                        }
                        p.tx_frames += 1;
                        (
                            p.node.clone(),
                            u32::from_be_bytes(p.ip),
                            p.link_up,
                            p.drop_pct,
                            p.uplink.clone(),
                        )
                    }
                    None => return,
                };
            let _ = (src_up, src_drop);

            // Learn source MAC (ignore multicast/broadcast source MACs)
            if (src_mac[0] & 1) == 0 {
                if inner.mac_table.len() >= 2048 && !inner.mac_table.contains_key(&src_mac) {
                    inner
                        .mac_table
                        .retain(|_, (_, seen)| seen.elapsed() < Duration::from_secs(300));
                }
                if inner.mac_table.len() < 2048 || inner.mac_table.contains_key(&src_mac) {
                    inner
                        .mac_table
                        .insert(src_mac, (src_port_id, Instant::now()));
                }
            }

            // Record every L2 frame in PCAPng
            if let Some(pcap) = inner.pcap.as_mut() {
                pcap.write_packet(frame, &format!("tx:{src_node}"));
            }
            self.total_frames.fetch_add(1, Ordering::Relaxed);

            // Check whether this frame is addressed to the gateway/uplink or is DHCP
            let to_gateway = dst_mac == GW_MAC || is_uplink_candidate(ethertype, frame);
            if to_gateway {
                if let Some(up) = src_uplink {
                    uplink_target = Some(up);
                    if dst_mac == GW_MAC {
                        // Unicast to gateway MAC -> send directly to uplink without flooding peers
                        drop(inner);
                        if let Some(up) = uplink_target {
                            up.send_frame(frame);
                        }
                        return;
                    }
                } else if let Some(reply) = build_switch_dhcp_reply(frame, src_ip) {
                    local_dhcp_reply = Some(reply);
                }
            }

            let is_broadcast_or_mcast = (dst_mac[0] & 1) == 1;
            let known_dst = if is_broadcast_or_mcast {
                None
            } else {
                inner
                    .mac_table
                    .get(&dst_mac)
                    .filter(|(_, seen)| seen.elapsed() < Duration::from_secs(300))
                    .map(|(id, _)| *id)
            };

            match known_dst {
                Some(dst_id) if dst_id != src_port_id => {
                    if let Some(dst) = inner.ports.get_mut(dst_id) {
                        if dst.closed || !dst.link_up || self.should_drop(dst.drop_pct) {
                            dst.dropped_frames += 1;
                        } else if dst.delay_ms > 0 {
                            delayed_deliveries.push((dst_id, dst.delay_ms));
                        } else if self.enqueue(dst, frame.to_vec()) {
                            immediate_irqs.push(dst.raise_irq.clone());
                        }
                    }
                }
                Some(_) => {
                    // Destined to sender's own MAC — drop (standard L2 switch behavior)
                }
                None => {
                    // Flood to all other active ports
                    for idx in 0..inner.ports.len() {
                        if idx == src_port_id {
                            continue;
                        }
                        let dst = &mut inner.ports[idx];
                        if dst.closed || !dst.link_up {
                            continue;
                        }
                        if self.should_drop(dst.drop_pct) {
                            dst.dropped_frames += 1;
                            continue;
                        }
                        if dst.delay_ms > 0 {
                            delayed_deliveries.push((idx, dst.delay_ms));
                        } else if self.enqueue(dst, frame.to_vec()) {
                            immediate_irqs.push(dst.raise_irq.clone());
                        }
                    }
                }
            }
        }

        for irq in immediate_irqs {
            (irq)();
        }
        for (dst_id, delay_ms) in delayed_deliveries {
            self.schedule_delayed_delivery(dst_id, delay_ms, frame.to_vec());
        }
        if let Some(up) = uplink_target {
            up.send_frame(frame);
        }
        if let Some(reply) = local_dhcp_reply {
            self.inject_uplink_reply(src_port_id, reply);
        }
    }
}

fn is_uplink_candidate(ethertype: u16, frame: &[u8]) -> bool {
    match ethertype {
        ETH_ARP if frame.len() >= 42 => {
            let tip = u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
            tip == GW_IP || tip == crate::net::DNS_IP
        }
        ETH_IP if frame.len() >= 34 => {
            let dst = u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]);
            // Gateway/DNS, external non-subnet IP, or broadcast (DHCP)
            dst == GW_IP
                || dst == crate::net::DNS_IP
                || dst == u32::MAX
                || (dst & MASK_IP) != NET_IP
        }
        _ => false,
    }
}

/// Guest-side handle representing one port on a [`VirtualSwitch`].
pub struct SwitchPort {
    switch: Arc<VirtualSwitch>,
    port_id: usize,
    mac: [u8; 6],
}

impl SwitchPort {
    pub fn port_id(&self) -> usize {
        self.port_id
    }

    pub fn attach_uplink(&self, uplink: Arc<NetStack>) {
        let mut inner = self.switch.inner.lock().unwrap();
        if let Some(p) = inner.ports.get_mut(self.port_id) {
            p.uplink = Some(uplink);
        }
    }
}

impl NetDevice for SwitchPort {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn rx_len(&self) -> usize {
        let inner = self.switch.inner.lock().unwrap();
        inner
            .ports
            .get(self.port_id)
            .and_then(|p| p.rx_queue.front().map(|f| f.len()))
            .unwrap_or(0)
    }

    fn recv_frame(&self) -> Option<Vec<u8>> {
        let mut inner = self.switch.inner.lock().unwrap();
        let frame = inner.ports.get_mut(self.port_id)?.rx_queue.pop_front()?;
        self.switch
            .queued_bytes
            .fetch_sub(frame.len() as u64 + 64, Ordering::Relaxed);
        Some(frame)
    }

    fn send_frame(&self, frame: &[u8]) {
        self.switch.forward_from_port(self.port_id, frame);
    }

    fn shutdown(&self) {
        let uplink = {
            let mut inner = self.switch.inner.lock().unwrap();
            inner.mac_table.retain(|_, (id, _)| *id != self.port_id);
            let mut pending = self.switch.delayed.pending.lock().unwrap();
            pending
                .frames
                .retain(|Reverse((_, _, id, _))| *id != self.port_id);
            pending.bytes = pending
                .frames
                .iter()
                .map(|Reverse((_, _, _, f))| f.len())
                .sum();
            drop(pending);
            if let Some(p) = inner.ports.get_mut(self.port_id) {
                p.closed = true;
                p.link_up = false;
                while let Some(frame) = p.rx_queue.pop_front() {
                    self.switch
                        .queued_bytes
                        .fetch_sub(frame.len() as u64 + 64, Ordering::Relaxed);
                }
                p.uplink.take()
            } else {
                None
            }
        };
        if let Some(up) = uplink {
            up.shutdown();
        }
        self.switch.flush_pcap();
    }
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Zero-dependency Wireshark-compatible PCAPng writer (SHB + Ethernet IDB + EPB).
struct PcapNgWriter {
    file: File,
}

impl PcapNgWriter {
    fn new(mut file: File, iface_name: &str) -> std::io::Result<Self> {
        // 1. Section Header Block (SHB)
        let mut shb = Vec::with_capacity(28);
        shb.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes()); // Block Type
        shb.extend_from_slice(&28u32.to_le_bytes()); // Block Total Length
        shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes()); // Byte-Order Magic
        shb.extend_from_slice(&1u16.to_le_bytes()); // Major Version
        shb.extend_from_slice(&0u16.to_le_bytes()); // Minor Version
        shb.extend_from_slice(&(-1i64).to_le_bytes()); // Unspecified Section Length
        shb.extend_from_slice(&28u32.to_le_bytes()); // Trailing Block Total Length
        file.write_all(&shb)?;

        // 2. Interface Description Block (IDB, LINKTYPE_ETHERNET = 1)
        let name_bytes = iface_name.as_bytes();
        let name_pad = (4 - (name_bytes.len() % 4)) % 4;
        let opts_len = 4 + name_bytes.len() + name_pad + 4; // opt_if_name + opt_endofopt
        let idb_len = (20 + opts_len) as u32;
        let mut idb = Vec::with_capacity(idb_len as usize);
        idb.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // IDB
        idb.extend_from_slice(&idb_len.to_le_bytes());
        idb.extend_from_slice(&1u16.to_le_bytes()); // LINKTYPE_ETHERNET
        idb.extend_from_slice(&0u16.to_le_bytes()); // Reserved
        idb.extend_from_slice(&65535u32.to_le_bytes()); // SnapLen
        // Option 2: if_name
        idb.extend_from_slice(&2u16.to_le_bytes());
        idb.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        idb.extend_from_slice(name_bytes);
        idb.resize(idb.len() + name_pad, 0);
        // Option 0: endofopt
        idb.extend_from_slice(&0u32.to_le_bytes());
        idb.extend_from_slice(&idb_len.to_le_bytes());
        file.write_all(&idb)?;
        file.flush()?;

        Ok(Self { file })
    }

    fn write_packet(&mut self, frame: &[u8], comment: &str) {
        let now_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let ts_high = (now_us >> 32) as u32;
        let ts_low = (now_us & 0xffff_ffff) as u32;

        let cap_len = frame.len().min(65535);
        let frame_pad = (4 - (cap_len % 4)) % 4;

        let comment_bytes = comment.as_bytes();
        let comment_pad = (4 - (comment_bytes.len() % 4)) % 4;
        let opts_len = if !comment_bytes.is_empty() {
            4 + comment_bytes.len() + comment_pad + 4
        } else {
            0
        };

        let epb_len = (32 + cap_len + frame_pad + opts_len) as u32;
        let mut epb = Vec::with_capacity(epb_len as usize);
        epb.extend_from_slice(&0x0000_0006u32.to_le_bytes()); // EPB
        epb.extend_from_slice(&epb_len.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes()); // Interface ID 0
        epb.extend_from_slice(&ts_high.to_le_bytes());
        epb.extend_from_slice(&ts_low.to_le_bytes());
        epb.extend_from_slice(&(cap_len as u32).to_le_bytes());
        epb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        epb.extend_from_slice(&frame[..cap_len]);
        epb.resize(epb.len() + frame_pad, 0);

        if !comment_bytes.is_empty() {
            epb.extend_from_slice(&1u16.to_le_bytes()); // opt_comment
            epb.extend_from_slice(&(comment_bytes.len() as u16).to_le_bytes());
            epb.extend_from_slice(comment_bytes);
            epb.resize(epb.len() + comment_pad, 0);
            epb.extend_from_slice(&0u32.to_le_bytes()); // opt_endofopt
        }

        epb.extend_from_slice(&epb_len.to_le_bytes());
        let _ = self.file.write_all(&epb);
    }

    fn flush(&mut self) {
        let _ = self.file.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_releases_queued_frames_and_learned_addresses() {
        let switch = VirtualSwitch::new("switch");
        let (ma, ia) = VirtualSwitch::allocate_identity(0);
        let (mb, ib) = VirtualSwitch::allocate_identity(1);
        let a = switch.add_port("a", ma, ia, Arc::new(|| {}), None);
        let b = switch.add_port("b", mb, ib, Arc::new(|| {}), None);
        a.send_frame(&eth_frame(mb, ma, b"hello"));
        b.send_frame(&eth_frame(ma, mb, b"reply"));
        a.recv_frame().unwrap();
        assert!(switch.queued_bytes.load(Ordering::Relaxed) > 0);
        b.shutdown();
        assert_eq!(switch.queued_bytes.load(Ordering::Relaxed), 0);
        assert!(switch.mac_table().iter().all(|e| e.port_id != b.port_id()));
    }

    #[test]
    fn delayed_frames_are_delivered_in_deadline_order() {
        let switch = VirtualSwitch::new("switch0");
        let (ready, delivered) = std::sync::mpsc::channel();
        let (mac, ip) = VirtualSwitch::allocate_identity(0);
        let port = switch.add_port(
            "guest",
            mac,
            ip,
            Arc::new(move || {
                let _ = ready.send(());
            }),
            None,
        );
        switch.schedule_delayed_delivery(port.port_id(), 60_000, vec![1]);
        switch.schedule_delayed_delivery(port.port_id(), 10, vec![2]);
        delivered.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(port.recv_frame(), Some(vec![2]));
    }

    #[test]
    fn full_delay_queue_counts_dropped_frames() {
        let switch = VirtualSwitch::new("switch0");
        let (mac, ip) = VirtualSwitch::allocate_identity(0);
        let port = switch.add_port("guest", mac, ip, Arc::new(|| {}), None);
        for _ in 0..=MAX_DELAYED_FRAMES {
            switch.schedule_delayed_delivery(port.port_id(), 60_000, vec![1]);
        }
        assert_eq!(
            switch.delayed.pending.lock().unwrap().frames.len(),
            MAX_DELAYED_FRAMES,
        );
        assert_eq!(switch.port_stats()[0].dropped_frames, 1);
    }
    use std::sync::atomic::AtomicUsize;

    fn eth_frame(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(14 + payload.len());
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ETH_IP.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn switch_learns_macs_forwards_unicast_and_honors_cut_reconnect() {
        let sw = VirtualSwitch::new("switch0");
        let irq1 = Arc::new(AtomicUsize::new(0));
        let irq2 = Arc::new(AtomicUsize::new(0));
        let irq3 = Arc::new(AtomicUsize::new(0));

        let (m1, ip1) = VirtualSwitch::allocate_identity(0);
        let (m2, ip2) = VirtualSwitch::allocate_identity(1);
        let (m3, ip3) = VirtualSwitch::allocate_identity(2);

        let i1 = irq1.clone();
        let p1 = sw.add_port(
            "node1",
            m1,
            ip1,
            Arc::new(move || {
                i1.fetch_add(1, Ordering::SeqCst);
            }),
            None,
        );
        let i2 = irq2.clone();
        let p2 = sw.add_port(
            "node2",
            m2,
            ip2,
            Arc::new(move || {
                i2.fetch_add(1, Ordering::SeqCst);
            }),
            None,
        );
        let i3 = irq3.clone();
        let p3 = sw.add_port(
            "node3",
            m3,
            ip3,
            Arc::new(move || {
                i3.fetch_add(1, Ordering::SeqCst);
            }),
            None,
        );

        // 1. Broadcast from node1 floods to node2 & node3 (not back to node1)
        p1.send_frame(&eth_frame([0xff; 6], m1, b"hello-all"));
        assert_eq!(p1.rx_len(), 0);
        assert!(p2.recv_frame().is_some());
        assert!(p3.recv_frame().is_some());
        assert_eq!(irq2.load(Ordering::SeqCst), 1);
        assert_eq!(irq3.load(Ordering::SeqCst), 1);

        // 2. Node2 replies unicast to learned m1 -> delivered ONLY to node1, NOT node3
        p2.send_frame(&eth_frame(m1, m2, b"reply-to-1"));
        assert!(p1.recv_frame().is_some());
        assert_eq!(p3.rx_len(), 0);
        assert_eq!(sw.mac_table().len(), 2);

        // 3. Cut node2's link -> unicast to node2 is dropped
        assert!(sw.cut_link("node2"));
        p1.send_frame(&eth_frame(m2, m1, b"dropped"));
        assert_eq!(p2.rx_len(), 0);

        // 4. Reconnect node2 -> unicast delivered again
        assert!(sw.reconnect_link("node2"));
        p1.send_frame(&eth_frame(m2, m1, b"back-online"));
        assert!(p2.recv_frame().is_some());
    }

    #[test]
    fn switch_writes_valid_pcapng_header_and_epb() {
        let dir = std::env::temp_dir().join(format!("unkernel-pcap-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.pcapng");
        let file = File::create(&path).unwrap();

        let sw = VirtualSwitch::new("switch0");
        sw.attach_pcap(file).unwrap();
        let (m1, ip1) = VirtualSwitch::allocate_identity(0);
        let (m2, ip2) = VirtualSwitch::allocate_identity(1);
        let p1 = sw.add_port("node1", m1, ip1, Arc::new(|| {}), None);
        let _p2 = sw.add_port("node2", m2, ip2, Arc::new(|| {}), None);

        p1.send_frame(&eth_frame([0xff; 6], m1, b"pcap-test-payload"));
        sw.flush_pcap();

        let raw = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);

        // Verify SHB magic (0x0a0d0d0a), Byte-Order Magic (0x1a2b3c4d), and EPB type (0x00000006)
        assert!(raw.len() > 80);
        assert_eq!(&raw[0..4], &0x0a0d_0d0au32.to_le_bytes());
        assert_eq!(&raw[8..12], &0x1a2b_3c4du32.to_le_bytes());
        assert!(raw.windows(17).any(|w| w == b"pcap-test-payload"));
    }
}

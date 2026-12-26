//! Graph-based L2 Virtual Network Fabric with per-cable fault injection, deterministic PRNG,
//! packet inspection hooks, MTU/PMTUD enforcement, bandwidth pacing, virtual L2 switches,
//! and PCAPng capture.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use unkernel_rs::NetDevice;

use crate::packet::{
    ETH_ARP, ETH_HDR_LEN, ETH_IP, Ipv4Summary, PcapNgWriter, build_icmp_frag_needed, parse_arp,
    parse_ethernet, parse_ipv4, rewrite_rx_mac, rewrite_tx_mac,
};

/// Maximum number of virtual L2 switches a single frame may traverse before being dropped.
const MAX_HOP_DEPTH: u8 = 8;
const MAX_RX_QUEUE_FRAMES: usize = 2048;
const MAX_DELAYED_FRAMES: usize = 4096;
const MAX_DELAYED_BYTES: usize = 16 << 20;

/// Direction along a [`Cable`] between its two configured endpoints `(node_a, node_b)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Endpoint A -> Endpoint B.
    AtoB,
    /// Endpoint B -> Endpoint A.
    BtoA,
}

/// Action returned by a user-supplied [`Cable::on_packet`] inspection callback.
#[derive(Debug, Clone)]
pub enum PacketAction {
    /// Forward the frame unmodified (still subject to cable drop/delay/MTU rules).
    Forward,
    /// Silently drop this frame.
    Drop,
    /// Forward with an additional one-way delay on top of the cable's configured delay.
    Delay(Duration),
    /// Replace the Ethernet frame bytes and forward.
    Modify(Vec<u8>),
}

/// Metadata and raw Ethernet frame passed to [`Cable::on_packet`] and
/// [`Cable::add_packet_filter`] callbacks.
#[non_exhaustive]
pub struct PacketContext<'a> {
    pub cable: &'a str,
    pub direction: Direction,
    pub src_node: &'a str,
    pub dst_node: &'a str,
    pub ethertype: u16,
    pub frame: &'a [u8],
    pub ipv4: Option<Ipv4Summary>,
}

pub(crate) type PacketFilterFn = Arc<dyn Fn(&PacketContext<'_>) -> PacketAction + Send + Sync>;

/// Handle identifying one filter registered with [`Cable::add_packet_filter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketFilterId(u64);

/// Per-direction fault configuration on a [`Cable`].
///
/// Start from [`LinkFaults::new`] (or `default()`) and chain the setters:
///
/// ```
/// use std::time::Duration;
/// use wirebench::LinkFaults;
///
/// let faults = LinkFaults::new()
///     .delay(Duration::from_millis(40))
///     .drop_rate(0.01)
///     .bandwidth_bytes_per_sec(Some(125_000));
/// assert_eq!(faults.bandwidth_bytes_per_sec, Some(125_000));
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LinkFaults {
    /// When `true`, all frames are dropped as if the cable were physically unplugged.
    pub cut: bool,
    /// One-way propagation delay.
    pub delay: Duration,
    /// Uniform random jitter (`±jitter`) applied around `delay`.
    pub jitter: Duration,
    /// Packet drop probability in `0.0..=1.0`.
    pub drop_rate: f64,
    /// Packet duplication probability in `0.0..=1.0`.
    pub duplicate_rate: f64,
    /// Optional L3 MTU limit in bytes (frames with `frame.len() - 14 > mtu` are dropped).
    pub mtu: Option<usize>,
    /// When `true` and an IPv4 frame with DF=1 exceeds `mtu`, synthesize ICMP Type 3 Code 4
    /// ("Fragmentation Needed") back to the sender so Linux PMTUD triggers.
    pub icmp_frag_needed: bool,
    /// Optional bandwidth ceiling in **bytes** per second (adds serialization pacing delay).
    /// A 1 Mbit/s link is `125_000`.
    pub bandwidth_bytes_per_sec: Option<u64>,
}

impl Default for LinkFaults {
    fn default() -> Self {
        Self {
            cut: false,
            delay: Duration::ZERO,
            jitter: Duration::ZERO,
            drop_rate: 0.0,
            duplicate_rate: 0.0,
            mtu: None,
            icmp_frag_needed: false,
            bandwidth_bytes_per_sec: None,
        }
    }
}

impl LinkFaults {
    /// Fault-free link: connected, no delay, loss, duplication, MTU limit, or bandwidth cap.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every frame as if the cable were unplugged.
    pub fn cut(mut self, cut: bool) -> Self {
        self.cut = cut;
        self
    }

    /// One-way propagation delay.
    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// Uniform random jitter applied around the delay.
    pub fn jitter(mut self, jitter: Duration) -> Self {
        self.jitter = jitter;
        self
    }

    /// Packet drop probability in `0.0..=1.0`.
    pub fn drop_rate(mut self, rate: f64) -> Self {
        self.drop_rate = rate;
        self
    }

    /// Packet duplication probability in `0.0..=1.0`.
    pub fn duplicate_rate(mut self, rate: f64) -> Self {
        self.duplicate_rate = rate;
        self
    }

    /// L3 MTU limit in bytes (`None` removes the limit).
    pub fn mtu(mut self, mtu: Option<usize>) -> Self {
        self.mtu = mtu;
        self
    }

    /// Answer oversized IPv4 DF=1 frames with ICMP "Fragmentation Needed".
    pub fn icmp_frag_needed(mut self, enabled: bool) -> Self {
        self.icmp_frag_needed = enabled;
        self
    }

    /// Bandwidth ceiling in **bytes** per second (`None` removes the cap).
    pub fn bandwidth_bytes_per_sec(mut self, bytes_per_sec: Option<u64>) -> Self {
        self.bandwidth_bytes_per_sec = bytes_per_sec;
        self
    }
}

/// Live counters for a [`Cable`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CableStats {
    pub frames_a_to_b: u64,
    pub frames_b_to_a: u64,
    pub bytes_a_to_b: u64,
    pub bytes_b_to_a: u64,
    pub dropped_cut: u64,
    pub dropped_loss: u64,
    pub dropped_mtu: u64,
    pub dropped_filter: u64,
    /// Frames discarded because the receiving node's RX queue or the fabric's delayed-delivery
    /// queue was full.
    pub dropped_queue_full: u64,
    /// Frames discarded after traversing more virtual switches than the fabric hop limit.
    pub dropped_hop_limit: u64,
    pub delayed_frames: u64,
    pub duplicated_frames: u64,
    pub icmp_frag_needed_sent: u64,
}

impl CableStats {
    pub fn total_frames(&self) -> u64 {
        self.frames_a_to_b + self.frames_b_to_a
    }

    pub fn total_dropped(&self) -> u64 {
        self.dropped_cut
            + self.dropped_loss
            + self.dropped_mtu
            + self.dropped_filter
            + self.dropped_queue_full
            + self.dropped_hop_limit
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SubnetIp {
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
}

impl SubnetIp {
    pub fn contains(&self, other: Ipv4Addr) -> bool {
        let mask = if self.prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - self.prefix_len.min(32))
        };
        (u32::from(self.ip) & mask) == (u32::from(other) & mask)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndpointKind {
    Vm,
    Switch,
}

struct EndpointState {
    name: String,
    kind: EndpointKind,
    logical_mac: [u8; 6],
    /// Wire MAC currently programmed into the guest's `eth0`. If a VM was restored from a
    /// `RamSnapshot` whose kernel still uses the snapshot's boot MAC, `FabricPort` translates
    /// transparently between `wire_mac` and `logical_mac`.
    wire_mac: [u8; 6],
    ips: Vec<SubnetIp>,
    cables: Vec<usize>,
    rx_queue: VecDeque<Vec<u8>>,
    raise_irq: Option<Arc<dyn Fn() + Send + Sync>>,
    closed: bool,
    /// For `EndpointKind::Switch`: learned `mac -> cable_id` forwarding table.
    mac_table: HashMap<[u8; 6], usize>,
}

struct CableState {
    name: String,
    node_a: usize,
    node_b: usize,
    faults_a_to_b: LinkFaults,
    faults_b_to_a: LinkFaults,
    filters: Vec<(PacketFilterId, PacketFilterFn)>,
    next_filter_id: u64,
    nat_filter: Option<(Direction, PacketFilterFn)>,
    stats: CableStats,
    prng_state: u64,
    next_free_a_to_b: Instant,
    next_free_b_to_a: Instant,
}

impl CableState {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.prng_state;
        if x == 0 {
            x = 0x9e37_79b9_7f4a_7c15;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.prng_state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_f64(&mut self) -> f64 {
        // Uniform in [0.0, 1.0)
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }

    fn peer_of(&self, node_id: usize) -> Option<(usize, Direction)> {
        if node_id == self.node_a {
            Some((self.node_b, Direction::AtoB))
        } else if node_id == self.node_b {
            Some((self.node_a, Direction::BtoA))
        } else {
            None
        }
    }

    fn faults(&self, dir: Direction) -> &LinkFaults {
        match dir {
            Direction::AtoB => &self.faults_a_to_b,
            Direction::BtoA => &self.faults_b_to_a,
        }
    }

    /// Replace one direction's faults. A changed bandwidth cap forgets the pacing backlog built
    /// up under the old one.
    fn set_faults(&mut self, dir: Direction, faults: LinkFaults) {
        if self.faults(dir).bandwidth_bytes_per_sec != faults.bandwidth_bytes_per_sec {
            *self.next_free_mut(dir) = Instant::now();
        }
        match dir {
            Direction::AtoB => self.faults_a_to_b = faults,
            Direction::BtoA => self.faults_b_to_a = faults,
        }
    }

    fn next_free_mut(&mut self, dir: Direction) -> &mut Instant {
        match dir {
            Direction::AtoB => &mut self.next_free_a_to_b,
            Direction::BtoA => &mut self.next_free_b_to_a,
        }
    }
}

struct FabricInner {
    endpoints: Vec<EndpointState>,
    cables: Vec<CableState>,
    mac_to_endpoint: HashMap<[u8; 6], usize>,
    pcap: Option<PcapNgWriter>,
}

impl FabricInner {
    /// Collect all `EndpointKind::Vm` endpoints reachable inside the L2 broadcast domain of
    /// `first_cable_id` leaving `src_id` (traversing virtual switches without crossing other VMs).
    fn reachable_vms_via_cable(&self, src_id: usize, first_cable_id: usize) -> Vec<usize> {
        let Some((first_peer, _)) = self.cables[first_cable_id].peer_of(src_id) else {
            return Vec::new();
        };
        let mut vms = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(src_id);
        let mut queue = VecDeque::new();
        queue.push_back(first_peer);
        while let Some(ep_id) = queue.pop_front() {
            if !visited.insert(ep_id) {
                continue;
            }
            let ep = &self.endpoints[ep_id];
            match ep.kind {
                EndpointKind::Vm => vms.push(ep_id),
                EndpointKind::Switch => {
                    for &cid in &ep.cables {
                        if let Some((next_peer, _)) = self.cables[cid].peer_of(ep_id)
                            && !visited.contains(&next_peer)
                        {
                            queue.push_back(next_peer);
                        }
                    }
                }
            }
        }
        vms
    }
}

// (due, sequence, cable, destination, hop depth at delivery, frame)
type ScheduledDelivery = (Instant, u64, usize, usize, u8, Vec<u8>);

#[derive(Default)]
struct DelayQueueState {
    heap: BinaryHeap<Reverse<ScheduledDelivery>>,
    bytes: usize,
    seq: u64,
    started: bool,
    stopped: bool,
}

#[derive(Default)]
struct DelayScheduler {
    state: Mutex<DelayQueueState>,
    wake: Condvar,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl DelayScheduler {
    fn next_due(&self) -> Option<ScheduledDelivery> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.stopped {
            let Some(Reverse((due, ..))) = st.heap.peek() else {
                st = self.wake.wait(st).unwrap_or_else(|e| e.into_inner());
                continue;
            };
            let wait = due.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                let Reverse(item) = st.heap.pop()?;
                st.bytes = st.bytes.saturating_sub(item.5.len());
                return Some(item);
            }
            let (next, _) = self
                .wake
                .wait_timeout(st, wait.min(Duration::from_secs(60)))
                .unwrap_or_else(|e| e.into_inner());
            st = next;
        }
        None
    }
}

fn sanitize_probability(rate: f64) -> f64 {
    if rate.is_nan() {
        0.0
    } else {
        rate.clamp(0.0, 1.0)
    }
}

fn sanitize_link_faults(mut faults: LinkFaults) -> LinkFaults {
    faults.drop_rate = sanitize_probability(faults.drop_rate);
    faults.duplicate_rate = sanitize_probability(faults.duplicate_rate);
    faults
}

/// Core in-process L2 virtual network fabric connecting all nodes and cables of a [`crate::Lab`].
///
/// All topology, fault, and queue state sits behind one mutex that is released before packet
/// filters, guest interrupts, and onward switch forwarding run. One mutex is enough: with 8 node
/// pairs contending on 4 host cores it moves about 430,000 frames/s, while 4 guest pairs running
/// bulk TCP produce about 22,000 (`fabric_lock_contention_report` measures the former). Virtual switches run no spanning
/// tree: [`crate::LabBuilder::validate`] rejects switch-to-switch cabling loops, and a frame that
/// still crosses more than 8 switches is dropped and counted in
/// [`CableStats::dropped_hop_limit`].
pub struct Fabric {
    seed: u64,
    inner: Mutex<FabricInner>,
    delayed: Arc<DelayScheduler>,
    total_frames: AtomicU64,
    shutdown_flag: AtomicBool,
}

impl Drop for Fabric {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Fabric {
    pub(crate) fn new(seed: u64) -> Arc<Self> {
        Arc::new(Self {
            seed,
            inner: Mutex::new(FabricInner {
                endpoints: Vec::new(),
                cables: Vec::new(),
                mac_to_endpoint: HashMap::new(),
                pcap: None,
            }),
            delayed: Arc::new(DelayScheduler::default()),
            total_frames: AtomicU64::new(0),
            shutdown_flag: AtomicBool::new(false),
        })
    }

    pub(crate) fn shutdown(&self) {
        if self.shutdown_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        {
            let mut st = self.delayed.state.lock().unwrap_or_else(|e| e.into_inner());
            st.stopped = true;
            st.heap.clear();
            st.bytes = 0;
            self.delayed.wake.notify_all();
        }
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for ep in &mut inner.endpoints {
                ep.closed = true;
                ep.rx_queue.clear();
            }
            if let Some(pcap) = inner.pcap.as_mut() {
                let _ = pcap.flush();
            }
        }
        let handle = self
            .delayed
            .worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle
            && h.thread().id() != std::thread::current().id()
        {
            let _ = h.join();
        }
    }

    pub(crate) fn attach_pcap(&self, file: File) -> std::io::Result<()> {
        let writer = PcapNgWriter::new(file, "wirebench0")?;
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).pcap = Some(writer);
        Ok(())
    }

    /// Flush the attached PCAPng capture, reporting the first write or flush error it has hit.
    /// A fabric without a capture returns `Ok(())`.
    pub fn flush_pcap(&self) -> std::io::Result<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match inner.pcap.as_mut() {
            Some(pcap) => pcap.flush(),
            None => Ok(()),
        }
    }

    /// Total frames forwarded across all cables.
    pub fn total_frames(&self) -> u64 {
        self.total_frames.load(Ordering::Relaxed)
    }

    pub(crate) fn add_endpoint(
        &self,
        name: String,
        kind: EndpointKind,
        logical_mac: [u8; 6],
        ips: Vec<SubnetIp>,
    ) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = inner.endpoints.len();
        inner.endpoints.push(EndpointState {
            name,
            kind,
            logical_mac,
            wire_mac: logical_mac,
            ips,
            cables: Vec::new(),
            rx_queue: VecDeque::new(),
            raise_irq: None,
            closed: false,
            mac_table: HashMap::new(),
        });
        if kind == EndpointKind::Vm {
            inner.mac_to_endpoint.insert(logical_mac, id);
        }
        id
    }

    pub(crate) fn add_cable(self: &Arc<Self>, name: String, node_a: usize, node_b: usize) -> Cable {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = inner.cables.len();
        let now = Instant::now();
        let cable_seed = self
            .seed
            .wrapping_add(((id as u64) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
            ^ 0xa076_1d64_78bd_642f;
        inner.cables.push(CableState {
            name: name.clone(),
            node_a,
            node_b,
            faults_a_to_b: LinkFaults::default(),
            faults_b_to_a: LinkFaults::default(),
            filters: Vec::new(),
            next_filter_id: 0,
            nat_filter: None,
            stats: CableStats::default(),
            prng_state: if cable_seed == 0 { 1 } else { cable_seed },
            next_free_a_to_b: now,
            next_free_b_to_a: now,
        });
        inner.endpoints[node_a].cables.push(id);
        inner.endpoints[node_b].cables.push(id);
        Cable {
            fabric: Arc::clone(self),
            cable_id: id,
            name,
        }
    }

    pub(crate) fn attach_vm_port(
        self: &Arc<Self>,
        endpoint_id: usize,
        wire_mac: [u8; 6],
        raise_irq: Arc<dyn Fn() + Send + Sync>,
    ) -> Arc<FabricPort> {
        let logical_mac = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let ep = &mut inner.endpoints[endpoint_id];
            ep.wire_mac = wire_mac;
            ep.raise_irq = Some(raise_irq);
            ep.closed = false;
            ep.logical_mac
        };
        Arc::new(FabricPort {
            fabric: Arc::clone(self),
            endpoint_id,
            logical_mac,
        })
    }

    pub(crate) fn set_endpoint_wire_mac(&self, endpoint_id: usize, wire_mac: [u8; 6]) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ep) = inner.endpoints.get_mut(endpoint_id) {
            ep.wire_mac = wire_mac;
        }
    }

    fn transmit_from_vm(self: &Arc<Self>, src_id: usize, raw_frame: &[u8]) {
        if !(ETH_HDR_LEN..=65535).contains(&raw_frame.len()) {
            return;
        }
        // Normalize guest wire MAC -> logical MAC before switching
        let frame = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ep) = inner.endpoints.get(src_id) else {
                return;
            };
            if ep.closed {
                return;
            };
            if ep.wire_mac != ep.logical_mac {
                rewrite_tx_mac(raw_frame, ep.wire_mac, ep.logical_mac)
            } else {
                raw_frame.to_vec()
            }
        };

        let Some((dst_mac, src_mac, ethertype)) = parse_ethernet(&frame) else {
            return;
        };

        // Determine candidate cables leaving `src_id`
        let target_cables: Vec<(usize, usize, Direction)> = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if (src_mac[0] & 1) == 0 {
                inner.mac_to_endpoint.insert(src_mac, src_id);
            }
            let Some(src_ep) = inner.endpoints.get(src_id) else {
                return;
            };
            if src_ep.closed || src_ep.cables.is_empty() {
                return;
            }
            let attached = src_ep.cables.clone();
            if attached.len() == 1 {
                let cid = attached[0];
                inner.cables[cid]
                    .peer_of(src_id)
                    .map(|(peer, dir)| vec![(cid, peer, dir)])
                    .unwrap_or_default()
            } else {
                // Multi-cable node (e.g. Linux router on single eth0 with isolated L2 cables):
                // 1) Unicast to known peer MAC -> send ONLY on cable whose L2 segment reaches that peer
                let is_bcast = (dst_mac[0] & 1) == 1;
                if !is_bcast
                    && let Some(&dst_ep_id) = inner.mac_to_endpoint.get(&dst_mac)
                    && let Some(matched) = attached.iter().find_map(|&cid| {
                        let (peer, dir) = inner.cables[cid].peer_of(src_id)?;
                        let is_match = peer == dst_ep_id
                            || (inner.endpoints[peer].kind == EndpointKind::Switch
                                && (inner.endpoints[peer].mac_table.contains_key(&dst_mac)
                                    || inner
                                        .reachable_vms_via_cable(src_id, cid)
                                        .contains(&dst_ep_id)));
                        is_match.then_some((cid, peer, dir))
                    })
                {
                    vec![matched]
                } else if ethertype == ETH_ARP
                    && let Some(arp) = parse_arp(&frame)
                {
                    // 2) ARP request/reply: prefer cables whose L2 segment owns `target_ip` or its subnet,
                    //    suppressing leaks to unrelated switches when a direct/segment IP match exists.
                    let exact_matches: Vec<(usize, usize, Direction)> = attached
                        .iter()
                        .filter_map(|&cid| {
                            let (peer, dir) = inner.cables[cid].peer_of(src_id)?;
                            let vms = inner.reachable_vms_via_cable(src_id, cid);
                            let exact = vms.iter().any(|&vm_id| {
                                inner.endpoints[vm_id]
                                    .ips
                                    .iter()
                                    .any(|s| s.ip == arp.target_ip)
                            });
                            exact.then_some((cid, peer, dir))
                        })
                        .collect();
                    if !exact_matches.is_empty() {
                        exact_matches
                    } else {
                        let subnet_matches: Vec<(usize, usize, Direction)> = attached
                            .iter()
                            .filter_map(|&cid| {
                                let (peer, dir) = inner.cables[cid].peer_of(src_id)?;
                                let vms = inner.reachable_vms_via_cable(src_id, cid);
                                let in_subnet = vms.iter().any(|&vm_id| {
                                    inner.endpoints[vm_id]
                                        .ips
                                        .iter()
                                        .any(|s| s.contains(arp.target_ip))
                                });
                                in_subnet.then_some((cid, peer, dir))
                            })
                            .collect();
                        if !subnet_matches.is_empty() {
                            subnet_matches
                        } else {
                            attached
                                .iter()
                                .filter_map(|&cid| {
                                    inner.cables[cid]
                                        .peer_of(src_id)
                                        .map(|(peer, dir)| (cid, peer, dir))
                                })
                                .collect()
                        }
                    }
                } else {
                    // 3) Broadcast / unknown -> flood all attached cables
                    attached
                        .iter()
                        .filter_map(|&cid| {
                            inner.cables[cid]
                                .peer_of(src_id)
                                .map(|(peer, dir)| (cid, peer, dir))
                        })
                        .collect()
                }
            }
        };

        for (cable_id, dst_id, dir) in target_cables {
            self.traverse_cable(cable_id, src_id, dst_id, dir, frame.clone(), 0);
        }
    }

    fn traverse_cable(
        self: &Arc<Self>,
        cable_id: usize,
        src_id: usize,
        dst_id: usize,
        dir: Direction,
        mut frame: Vec<u8>,
        hop_depth: u8,
    ) {
        if !(ETH_HDR_LEN..=65535).contains(&frame.len()) {
            return;
        }
        if hop_depth > MAX_HOP_DEPTH {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.cables[cable_id].stats.dropped_hop_limit += 1;
            return;
        }
        let Some((_, _, mut ethertype)) = parse_ethernet(&frame) else {
            return;
        };

        // Check `cut` before invoking filters and snapshot filter handles outside the mutex.
        let (cable_name, src_name, dst_name, user_filters, nat_filter) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.cables[cable_id].faults(dir).cut {
                inner.cables[cable_id].stats.dropped_cut += 1;
                return;
            }
            let c = &inner.cables[cable_id];
            (
                c.name.clone(),
                inner.endpoints[src_id].name.clone(),
                inner.endpoints[dst_id].name.clone(),
                c.filters
                    .iter()
                    .map(|(_, cb)| Arc::clone(cb))
                    .collect::<Vec<_>>(),
                c.nat_filter.clone(),
            )
        };

        // Order NAT and user cable hooks so a user wire-tap on a NATted cable sees wire-side IPs:
        // outbound (`dir == nat_outbound`): NAT translates LAN -> WAN first, then user filters run;
        // inbound (`dir != nat_outbound`): user filters see the WAN frame first, then NAT
        // translates WAN -> LAN. User filters always run in registration order.
        let mut hooks: Vec<PacketFilterFn> = user_filters;
        let nat_outbound = nat_filter.as_ref().map(|(out_dir, _)| dir == *out_dir);
        if let Some((_, nat_cb)) = &nat_filter {
            if nat_outbound == Some(true) {
                hooks.insert(0, Arc::clone(nat_cb));
            } else {
                hooks.push(Arc::clone(nat_cb));
            }
        }
        // Inbound NAT runs last. Keep the frame it replaced, because an ICMP error must quote
        // the packet as its WAN sender sent it.
        let inbound_nat_hook = (nat_outbound == Some(false)).then(|| hooks.len() - 1);
        let mut pre_nat_frame: Option<Vec<u8>> = None;

        let mut extra_delay = Duration::ZERO;
        for (hook_idx, cb) in hooks.into_iter().enumerate() {
            let ipv4 = parse_ipv4(&frame);
            let ctx = PacketContext {
                cable: &cable_name,
                direction: dir,
                src_node: &src_name,
                dst_node: &dst_name,
                ethertype,
                frame: &frame,
                ipv4,
            };
            match cb(&ctx) {
                PacketAction::Forward => {}
                PacketAction::Drop => {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    inner.cables[cable_id].stats.dropped_filter += 1;
                    return;
                }
                PacketAction::Delay(d) => {
                    extra_delay = extra_delay.saturating_add(d);
                }
                PacketAction::Modify(new_frame) => {
                    if !(ETH_HDR_LEN..=65535).contains(&new_frame.len()) {
                        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        inner.cables[cable_id].stats.dropped_filter += 1;
                        return;
                    }
                    let Some((_, _, new_ethertype)) = parse_ethernet(&new_frame) else {
                        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        inner.cables[cable_id].stats.dropped_filter += 1;
                        return;
                    };
                    ethertype = new_ethertype;
                    let replaced = std::mem::replace(&mut frame, new_frame);
                    if inbound_nat_hook == Some(hook_idx) {
                        pre_nat_frame = Some(replaced);
                    }
                }
            }
        }

        let mut icmp_reply: Option<(usize, Vec<u8>)> = None;
        let mut copies: usize = 1;
        let mut copy_delays = [Duration::ZERO; 2];
        // Link time charged to each copy by bandwidth pacing.
        let mut serial = Duration::ZERO;

        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let FabricInner {
                endpoints,
                cables,
                pcap,
                ..
            } = &mut *inner;

            let cable = &mut cables[cable_id];
            let faults = cable.faults(dir).clone();

            if faults.cut {
                cable.stats.dropped_cut += 1;
                return;
            }

            // MTU enforcement across all EtherTypes; ICMPv4 Frag Needed synthesis only for IPv4 DF=1.
            if let Some(mtu) = faults.mtu {
                let l3_len = frame.len().saturating_sub(ETH_HDR_LEN);
                if l3_len > mtu {
                    cable.stats.dropped_mtu += 1;
                    if ethertype == ETH_IP
                        && faults.icmp_frag_needed
                        && let Some(ip) = parse_ipv4(&frame)
                        && ip.dont_fragment
                    {
                        let orig_dst_mac = parse_ethernet(&frame)
                            .map(|(dst, _, _)| dst)
                            .unwrap_or([0; 6]);
                        let responder_mac = if endpoints[dst_id].kind == EndpointKind::Switch
                            || endpoints[dst_id].logical_mac == [0; 6]
                        {
                            if orig_dst_mac != [0; 6] && (orig_dst_mac[0] & 1) == 0 {
                                orig_dst_mac
                            } else {
                                [0x52, 0x54, 0x00, 0xff, 0xff, 0xfe]
                            }
                        } else {
                            endpoints[dst_id].logical_mac
                        };
                        let responder_ip = endpoints[dst_id]
                            .ips
                            .first()
                            .map(|s| s.ip)
                            .unwrap_or_else(|| {
                                if ip.dst_ip != ip.src_ip
                                    && !ip.dst_ip.is_broadcast()
                                    && !ip.dst_ip.is_multicast()
                                    && !ip.dst_ip.is_unspecified()
                                {
                                    ip.dst_ip
                                } else {
                                    Ipv4Addr::new(169, 254, 0, 1)
                                }
                            });
                        if let Some(icmp) = build_icmp_frag_needed(
                            pre_nat_frame.as_deref().unwrap_or(&frame),
                            responder_mac,
                            responder_ip,
                            mtu.min(u16::MAX as usize) as u16,
                        ) {
                            cable.stats.icmp_frag_needed_sent += 1;
                            if let Some(w) = pcap.as_mut() {
                                w.write_packet(
                                    &icmp,
                                    &format!("{cable_name}:{dst_name}->{src_name}:pmtud"),
                                );
                            }
                            icmp_reply = Some((src_id, icmp));
                        }
                    }
                    drop(inner);
                    if let Some((target_id, mut reply)) = icmp_reply {
                        // The reply to an outbound frame quotes its translated form and is
                        // addressed to the WAN IP: send it back in through the NAT.
                        if nat_outbound == Some(true)
                            && let Some((_, nat_cb)) = &nat_filter
                        {
                            let ctx = PacketContext {
                                cable: &cable_name,
                                direction: match dir {
                                    Direction::AtoB => Direction::BtoA,
                                    Direction::BtoA => Direction::AtoB,
                                },
                                src_node: &dst_name,
                                dst_node: &src_name,
                                ethertype: ETH_IP,
                                frame: &reply,
                                ipv4: parse_ipv4(&reply),
                            };
                            if let PacketAction::Modify(translated) = nat_cb(&ctx) {
                                reply = translated;
                            }
                        }
                        self.deliver_to_endpoint(cable_id, target_id, reply, hop_depth);
                    }
                    return;
                }
            }

            // Probabilistic packet drop
            if faults.drop_rate > 0.0 {
                let drop_hit = faults.drop_rate >= 1.0 || cable.next_f64() < faults.drop_rate;
                if drop_hit {
                    cable.stats.dropped_loss += 1;
                    return;
                }
            }

            // Probabilistic packet duplication
            if faults.duplicate_rate > 0.0 {
                let dup_hit =
                    faults.duplicate_rate >= 1.0 || cable.next_f64() < faults.duplicate_rate;
                if dup_hit {
                    copies = 2;
                    cable.stats.duplicated_frames += 1;
                }
            }

            // Compute latency per copy so duplicated frames sample jitter independently.
            for slot in copy_delays.iter_mut().take(copies) {
                let mut delay = faults.delay.saturating_add(extra_delay);
                if !faults.jitter.is_zero() {
                    let jitter_ns = faults.jitter.as_nanos().min(u64::MAX as u128) as u64;
                    let span = jitter_ns.saturating_mul(2).saturating_add(1);
                    let offset = (cable.next_u64() % span) as i128 - (jitter_ns as i128);
                    let base_ns = delay.as_nanos() as i128 + offset;
                    delay = Duration::from_nanos(base_ns.max(0) as u64);
                }
                if let Some(bps) = faults.bandwidth_bytes_per_sec
                    && bps > 0
                {
                    let serial_ns = ((frame.len() as u128) * 1_000_000_000u128) / (bps as u128);
                    serial = Duration::from_nanos(serial_ns.min(u64::MAX as u128) as u64);
                    let now = Instant::now();
                    let next_free = cable.next_free_mut(dir);
                    let start = (*next_free).max(now);
                    let finish = start + serial;
                    *next_free = finish;
                    let pacing_wait = finish.saturating_duration_since(now);
                    delay = delay.saturating_add(pacing_wait);
                }
                *slot = delay;
            }

            // Update stats & PCAPng
            match dir {
                Direction::AtoB => {
                    cable.stats.frames_a_to_b += 1;
                    cable.stats.bytes_a_to_b += frame.len() as u64;
                }
                Direction::BtoA => {
                    cable.stats.frames_b_to_a += 1;
                    cable.stats.bytes_b_to_a += frame.len() as u64;
                }
            }
            if copy_delays[..copies].iter().any(|d| !d.is_zero()) {
                cable.stats.delayed_frames += 1;
            }
            if let Some(w) = pcap.as_mut() {
                w.write_packet(&frame, &format!("{cable_name}:{src_name}->{dst_name}"));
            }
            self.total_frames.fetch_add(1, Ordering::Relaxed);
        }

        for &copy_delay in &copy_delays[..copies] {
            let f = frame.clone();
            if copy_delay.is_zero() {
                self.deliver_to_endpoint(cable_id, dst_id, f, hop_depth);
            } else if !self.schedule_delayed(cable_id, dst_id, copy_delay, hop_depth, f)
                && !serial.is_zero()
            {
                // A tail-dropped frame never occupied the link: give its time back.
                let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let next_free = inner.cables[cable_id].next_free_mut(dir);
                if let Some(refunded) = next_free.checked_sub(serial) {
                    *next_free = refunded;
                }
            }
        }
    }

    /// Queue `frame` for delivery after `delay`. Returns `false` when the full delayed-delivery
    /// queue dropped it.
    fn schedule_delayed(
        self: &Arc<Self>,
        cable_id: usize,
        dst_id: usize,
        delay: Duration,
        hop_depth: u8,
        frame: Vec<u8>,
    ) -> bool {
        let Some(due) = Instant::now().checked_add(delay) else {
            return true;
        };
        let mut st = self.delayed.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.stopped {
            return true;
        }
        if st.heap.len() >= MAX_DELAYED_FRAMES
            || frame.len() > MAX_DELAYED_BYTES.saturating_sub(st.bytes)
        {
            drop(st);
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.cables[cable_id].stats.dropped_queue_full += 1;
            return false;
        }
        if !st.started {
            let weak: Weak<Fabric> = Arc::downgrade(self);
            let sched = Arc::clone(&self.delayed);
            let Ok(handle) = std::thread::Builder::new()
                .name("wirebench-fabric-delay".into())
                .spawn(move || {
                    while let Some((_, _, cid, target_id, depth, pkt)) = sched.next_due() {
                        let Some(fab) = weak.upgrade() else {
                            break;
                        };
                        fab.deliver_delayed(cid, target_id, depth, pkt);
                    }
                })
            else {
                return true;
            };
            *self
                .delayed
                .worker
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(handle);
            st.started = true;
        }
        st.bytes += frame.len();
        let seq = st.seq;
        st.seq = seq.wrapping_add(1);
        st.heap
            .push(Reverse((due, seq, cable_id, dst_id, hop_depth, frame)));
        self.delayed.wake.notify_one();
        true
    }

    fn deliver_delayed(
        self: &Arc<Self>,
        cable_id: usize,
        dst_id: usize,
        hop_depth: u8,
        frame: Vec<u8>,
    ) {
        // Re-check whether the cable was cut while the frame was in flight
        let still_cut = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let c = &inner.cables[cable_id];
            let dir = if dst_id == c.node_b {
                Direction::AtoB
            } else {
                Direction::BtoA
            };
            c.faults(dir).cut
        };
        if still_cut {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.cables[cable_id].stats.dropped_cut += 1;
            return;
        }
        self.deliver_to_endpoint(cable_id, dst_id, frame, hop_depth);
    }

    fn deliver_to_endpoint(
        self: &Arc<Self>,
        ingress_cable_id: usize,
        dst_id: usize,
        frame: Vec<u8>,
        hop_depth: u8,
    ) {
        let mut switch_forwards: Vec<(usize, usize, Direction)> = Vec::new();
        let mut irq_to_raise: Option<Arc<dyn Fn() + Send + Sync>> = None;

        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let kind = inner.endpoints[dst_id].kind;
            match kind {
                EndpointKind::Vm => {
                    let ep = &mut inner.endpoints[dst_id];
                    if ep.closed {
                        return;
                    }
                    let delivered = if ep.wire_mac != ep.logical_mac {
                        rewrite_rx_mac(&frame, ep.logical_mac, ep.wire_mac)
                    } else {
                        frame.clone()
                    };
                    if ep.rx_queue.len() < MAX_RX_QUEUE_FRAMES {
                        ep.rx_queue.push_back(delivered);
                        irq_to_raise = ep.raise_irq.clone();
                    } else {
                        inner.cables[ingress_cable_id].stats.dropped_queue_full += 1;
                    }
                }
                EndpointKind::Switch => {
                    if let Some((dst_mac, src_mac, _)) = parse_ethernet(&frame) {
                        if (src_mac[0] & 1) == 0 && src_mac != [0; 6] {
                            inner.endpoints[dst_id]
                                .mac_table
                                .insert(src_mac, ingress_cable_id);
                        }
                        let is_bcast = (dst_mac[0] & 1) == 1;
                        let known_out = if is_bcast {
                            None
                        } else {
                            inner.endpoints[dst_id].mac_table.get(&dst_mac).copied()
                        };
                        match known_out {
                            Some(out_cid) if out_cid != ingress_cable_id => {
                                if let Some((peer, dir)) = inner.cables[out_cid].peer_of(dst_id) {
                                    switch_forwards.push((out_cid, peer, dir));
                                }
                            }
                            Some(_) => {
                                // Destined back to ingress cable -> drop
                            }
                            None => {
                                let attached = inner.endpoints[dst_id].cables.clone();
                                for out_cid in attached {
                                    if out_cid == ingress_cable_id {
                                        continue;
                                    }
                                    if let Some((peer, dir)) = inner.cables[out_cid].peer_of(dst_id)
                                    {
                                        switch_forwards.push((out_cid, peer, dir));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(irq) = irq_to_raise {
            (irq)();
        }
        for (out_cid, peer_id, dir) in switch_forwards {
            self.traverse_cable(
                out_cid,
                dst_id,
                peer_id,
                dir,
                frame.clone(),
                hop_depth.saturating_add(1),
            );
        }
    }
}

/// Guest-side [`NetDevice`] implementation wiring one Linux VM's `eth0` into a [`Fabric`].
pub(crate) struct FabricPort {
    fabric: Arc<Fabric>,
    endpoint_id: usize,
    logical_mac: [u8; 6],
}

impl NetDevice for FabricPort {
    fn mac(&self) -> [u8; 6] {
        self.logical_mac
    }

    fn rx_len(&self) -> usize {
        let inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .endpoints
            .get(self.endpoint_id)
            .and_then(|ep| ep.rx_queue.front().map(|f| f.len()))
            .unwrap_or(0)
    }

    fn recv_frame(&self) -> Option<Vec<u8>> {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .endpoints
            .get_mut(self.endpoint_id)?
            .rx_queue
            .pop_front()
    }

    fn send_frame(&self, frame: &[u8]) {
        self.fabric.transmit_from_vm(self.endpoint_id, frame);
    }

    fn shutdown(&self) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ep) = inner.endpoints.get_mut(self.endpoint_id) {
            ep.closed = true;
            ep.rx_queue.clear();
        }
    }
}

/// Live handle to a virtual L2 Ethernet cable connecting two nodes (or a node and a virtual switch).
///
/// Cheaply cloneable (`Arc`-backed) and thread-safe: tests can call `cut()`, `reconnect()`,
/// `set_delay()`, `set_drop_rate()`, `set_mtu()`, or `add_packet_filter()` live while guest binaries
/// are communicating across the cable.
#[derive(Clone)]
pub struct Cable {
    fabric: Arc<Fabric>,
    cable_id: usize,
    name: String,
}

impl std::fmt::Debug for Cable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cable")
            .field("id", &self.cable_id)
            .field("name", &self.name)
            .finish()
    }
}

impl Cable {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Unplug the virtual cable in both directions (100% packet drop).
    pub fn cut(&self) {
        self.set_cut(true);
    }

    /// Reconnect the virtual cable in both directions.
    pub fn reconnect(&self) {
        self.set_cut(false);
    }

    pub fn set_cut(&self, cut: bool) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.faults_a_to_b.cut = cut;
        c.faults_b_to_a.cut = cut;
    }

    /// Returns `true` when the cable is cut in both directions (`AtoB` and `BtoA`).
    ///
    /// One-way cuts configured via [`Self::set_direction_faults`] return `false`.
    pub fn is_cut(&self) -> bool {
        let inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &inner.cables[self.cable_id];
        c.faults_a_to_b.cut && c.faults_b_to_a.cut
    }

    /// Set symmetric one-way propagation delay (RTT increases by ~`2 * delay`).
    pub fn set_delay(&self, delay: Duration) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.faults_a_to_b.delay = delay;
        c.faults_b_to_a.delay = delay;
    }

    /// Set symmetric uniform random jitter (`±jitter`) around the configured delay.
    pub fn set_jitter(&self, jitter: Duration) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.faults_a_to_b.jitter = jitter;
        c.faults_b_to_a.jitter = jitter;
    }

    /// Set symmetric packet drop probability (`0.0..=1.0`, clamped).
    pub fn set_drop_rate(&self, rate: f64) {
        let rate = sanitize_probability(rate);
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.faults_a_to_b.drop_rate = rate;
        c.faults_b_to_a.drop_rate = rate;
    }

    /// Set symmetric packet duplication probability (`0.0..=1.0`, clamped).
    pub fn set_duplicate_rate(&self, rate: f64) {
        let rate = sanitize_probability(rate);
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.faults_a_to_b.duplicate_rate = rate;
        c.faults_b_to_a.duplicate_rate = rate;
    }

    /// Enforce an L3 MTU ceiling (bytes) in both directions by silently dropping larger frames.
    /// Pass `None` to remove the limit.
    pub fn set_mtu(&self, mtu: Option<usize>) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.faults_a_to_b.mtu = mtu;
        c.faults_b_to_a.mtu = mtu;
        c.faults_a_to_b.icmp_frag_needed = false;
        c.faults_b_to_a.icmp_frag_needed = false;
    }

    /// Enforce an L3 MTU ceiling and send ICMP Type 3 Code 4 ("Fragmentation Needed") back to
    /// senders when IPv4 DF=1 is set, enabling real Linux Path MTU Discovery (PMTUD) tests.
    pub fn set_mtu_with_pmtud(&self, mtu: usize) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.faults_a_to_b.mtu = Some(mtu);
        c.faults_b_to_a.mtu = Some(mtu);
        c.faults_a_to_b.icmp_frag_needed = true;
        c.faults_b_to_a.icmp_frag_needed = true;
    }

    /// Cap symmetric link bandwidth in **bytes** per second (`None` removes the cap).
    ///
    /// The unit is bytes, not bits: a 1 Mbit/s link is `Some(125_000)`.
    pub fn set_bandwidth_bytes_per_sec(&self, bytes_per_sec: Option<u64>) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        for dir in [Direction::AtoB, Direction::BtoA] {
            let faults = c.faults(dir).clone().bandwidth_bytes_per_sec(bytes_per_sec);
            c.set_faults(dir, faults);
        }
    }

    /// Cap symmetric link bandwidth. Despite the `bps` suffix the argument is **bytes** per
    /// second, exactly like [`Self::set_bandwidth_bytes_per_sec`].
    #[deprecated(
        since = "0.2.0",
        note = "the argument is bytes per second, not bits; use `set_bandwidth_bytes_per_sec`"
    )]
    pub fn set_bandwidth_bps(&self, bytes_per_sec: Option<u64>) {
        self.set_bandwidth_bytes_per_sec(bytes_per_sec);
    }

    /// Configure asymmetric faults for one direction (`Direction::AtoB` or `Direction::BtoA`).
    ///
    /// Clamps `drop_rate` and `duplicate_rate` into `0.0..=1.0`.
    pub fn set_direction_faults(&self, dir: Direction, faults: LinkFaults) {
        let faults = sanitize_link_faults(faults);
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.cables[self.cable_id].set_faults(dir, faults);
    }

    /// Reset all link faults (reconnect, zero delay/jitter/loss/MTU/bandwidth, remove every user
    /// packet filter). Any attached [`crate::NatTable`] remains active.
    pub fn clear_faults(&self) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.set_faults(Direction::AtoB, LinkFaults::default());
        c.set_faults(Direction::BtoA, LinkFaults::default());
        c.filters.clear();
    }

    /// Install `callback` as the only user packet filter on this cable, replacing every filter
    /// registered earlier through `on_packet` or [`Self::add_packet_filter`].
    pub fn on_packet<F>(&self, callback: F)
    where
        F: Fn(&PacketContext<'_>) -> PacketAction + Send + Sync + 'static,
    {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut inner.cables[self.cable_id];
        c.filters.clear();
        Self::push_filter(c, Arc::new(callback));
    }

    /// Append `callback` to this cable's packet filter chain and return its handle.
    ///
    /// Filters run in registration order for every L2 frame traversing the cable. Each one sees
    /// the frame as rewritten by the filters before it, `Delay` actions add up, and the first
    /// `Drop` ends the chain.
    pub fn add_packet_filter<F>(&self, callback: F) -> PacketFilterId
    where
        F: Fn(&PacketContext<'_>) -> PacketAction + Send + Sync + 'static,
    {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::push_filter(&mut inner.cables[self.cable_id], Arc::new(callback))
    }

    fn push_filter(cable: &mut CableState, callback: PacketFilterFn) -> PacketFilterId {
        let id = PacketFilterId(cable.next_filter_id);
        cable.next_filter_id += 1;
        cable.filters.push((id, callback));
        id
    }

    /// Remove one filter registered with [`Self::add_packet_filter`]. Returns `false` when the
    /// handle is no longer registered on this cable.
    pub fn remove_packet_filter(&self, id: PacketFilterId) -> bool {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        let filters = &mut inner.cables[self.cable_id].filters;
        let before = filters.len();
        filters.retain(|(existing, _)| *existing != id);
        filters.len() != before
    }

    pub(crate) fn set_nat_filter<F>(&self, outbound_dir: Direction, callback: F)
    where
        F: Fn(&PacketContext<'_>) -> PacketAction + Send + Sync + 'static,
    {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.cables[self.cable_id].nat_filter = Some((outbound_dir, Arc::new(callback)));
    }

    /// Remove every user packet filter (preserving any attached [`crate::NatTable`]).
    pub fn clear_packet_filter(&self) {
        let mut inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.cables[self.cable_id].filters.clear();
    }

    /// Snapshot live frame and drop counters for this cable.
    pub fn stats(&self) -> CableStats {
        let inner = self.fabric.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.cables[self.cable_id].stats.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_switch_delivery_respects_the_existing_hop_limit() {
        let fabric = Fabric::new(42);
        let sender_mac = [0x02, 0, 0, 0, 0, 1];
        let sender = fabric.add_endpoint("sender".into(), EndpointKind::Vm, sender_mac, vec![]);
        let switch = fabric.add_endpoint("switch".into(), EndpointKind::Switch, [0; 6], vec![]);
        let peer = fabric.add_endpoint(
            "peer".into(),
            EndpointKind::Vm,
            [0x02, 0, 0, 0, 0, 2],
            vec![],
        );
        let ingress = fabric.add_cable("ingress".into(), sender, switch);
        let egress = fabric.add_cable("egress".into(), switch, peer);
        let mut frame = vec![0u8; 60];
        frame[..6].fill(0xff);
        frame[6..12].copy_from_slice(&sender_mac);
        frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());

        fabric.deliver_delayed(ingress.cable_id, switch, MAX_HOP_DEPTH, frame.clone());
        assert_eq!(egress.stats().total_frames(), 0);
        fabric.deliver_delayed(ingress.cable_id, switch, MAX_HOP_DEPTH - 1, frame);
        assert_eq!(egress.stats().total_frames(), 1);
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ipv4_udp_frame(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload_len: usize,
        df: bool,
    ) -> Vec<u8> {
        let l4_len = 8 + payload_len;
        let total_len = (20 + l4_len) as u16;
        let mut out = Vec::with_capacity(ETH_HDR_LEN + total_len as usize);
        out.extend_from_slice(&dst_mac);
        out.extend_from_slice(&src_mac);
        out.extend_from_slice(&ETH_IP.to_be_bytes());
        out.push(0x45);
        out.push(0);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(if df { 0x4000u16 } else { 0u16 }).to_be_bytes());
        out.push(64);
        out.push(crate::packet::PROTO_UDP);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&src_ip.octets());
        out.extend_from_slice(&dst_ip.octets());
        let ip_ck = crate::packet::internet_checksum(&out[ETH_HDR_LEN..ETH_HDR_LEN + 20]);
        out[ETH_HDR_LEN + 10..ETH_HDR_LEN + 12].copy_from_slice(&ip_ck.to_be_bytes());
        out.extend_from_slice(&src_port.to_be_bytes());
        out.extend_from_slice(&dst_port.to_be_bytes());
        out.extend_from_slice(&(l4_len as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.resize(ETH_HDR_LEN + total_len as usize, 0x5a);
        out
    }

    fn make_arp_request(src_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
        let mut out = Vec::with_capacity(ETH_HDR_LEN + 28);
        out.extend_from_slice(&[0xff; 6]);
        out.extend_from_slice(&src_mac);
        out.extend_from_slice(&ETH_ARP.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ETH_IP.to_be_bytes());
        out.push(6);
        out.push(4);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&src_mac);
        out.extend_from_slice(&sender_ip.octets());
        out.extend_from_slice(&[0; 6]);
        out.extend_from_slice(&target_ip.octets());
        out
    }

    #[test]
    fn nat_coexists_with_on_packet_and_clear_faults_and_cut_runs_before_hooks() {
        let fabric = Fabric::new(7);
        let r_mac = [0x02, 0, 0, 0, 0, 1];
        let s_mac = [0x02, 0, 0, 0, 0, 2];
        let r_id = fabric.add_endpoint("router".into(), EndpointKind::Vm, r_mac, vec![]);
        let s_id = fabric.add_endpoint("server".into(), EndpointKind::Vm, s_mac, vec![]);
        let r_port = fabric.attach_vm_port(r_id, r_mac, Arc::new(|| {}));
        let s_port = fabric.attach_vm_port(s_id, s_mac, Arc::new(|| {}));
        let wan = fabric.add_cable("wan".into(), r_id, s_id);

        let wan_ip = Ipv4Addr::new(198, 51, 100, 1);
        let srv_ip = Ipv4Addr::new(198, 51, 100, 2);
        let lan_ip = Ipv4Addr::new(10, 0, 0, 2);
        let nat = crate::NatTable::attach(&wan, wan_ip, Direction::AtoB);

        let hook_hits = Arc::new(AtomicU64::new(0));
        let hook_hits_cb = Arc::clone(&hook_hits);
        wan.on_packet(move |ctx| {
            hook_hits_cb.fetch_add(1, Ordering::Relaxed);
            // Wire tap on WAN cable always observes WAN IP, never private LAN IP
            assert_eq!(ctx.ipv4.as_ref().unwrap().src_ip, wan_ip);
            PacketAction::Forward
        });

        // While cut, neither NAT nor user hook runs
        wan.cut();
        let pkt = make_ipv4_udp_frame(r_mac, s_mac, lan_ip, srv_ip, 5000, 8080, 12, true);
        r_port.send_frame(&pkt);
        assert_eq!(hook_hits.load(Ordering::Relaxed), 0);
        assert!(nat.entries().is_empty());
        assert_eq!(wan.stats().dropped_cut, 1);

        // Reconnect: both NAT and user hook execute
        wan.reconnect();
        r_port.send_frame(&pkt);
        assert_eq!(hook_hits.load(Ordering::Relaxed), 1);
        assert_eq!(nat.entries().len(), 1);
        let rx = s_port.recv_frame().expect("server received NATted packet");
        assert_eq!(parse_ipv4(&rx).unwrap().src_ip, wan_ip);

        // clear_faults removes user hook and resets faults, while keeping NatTable active
        wan.clear_faults();
        let pkt2 = make_ipv4_udp_frame(r_mac, s_mac, lan_ip, srv_ip, 5001, 8080, 12, true);
        r_port.send_frame(&pkt2);
        assert_eq!(hook_hits.load(Ordering::Relaxed), 1);
        assert_eq!(nat.entries().len(), 2);
    }

    fn raw_frame(src_mac: [u8; 6], dst_mac: [u8; 6], len: usize) -> Vec<u8> {
        let mut frame = vec![0u8; len];
        frame[..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&src_mac);
        frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        frame
    }

    #[test]
    fn packet_filter_chain_runs_in_order_and_supports_removal_and_replacement() {
        let fabric = Fabric::new(3);
        let mac_a = [0x02, 0, 0, 0, 0, 1];
        let mac_b = [0x02, 0, 0, 0, 0, 2];
        let a = fabric.add_endpoint("a".into(), EndpointKind::Vm, mac_a, vec![]);
        let b = fabric.add_endpoint("b".into(), EndpointKind::Vm, mac_b, vec![]);
        let port_a = fabric.attach_vm_port(a, mac_a, Arc::new(|| {}));
        let port_b = fabric.attach_vm_port(b, mac_b, Arc::new(|| {}));
        let link = fabric.add_cable("link".into(), a, b);

        // The first filter tags the payload, the second only sees tagged frames.
        let tagger = link.add_packet_filter(|ctx| {
            let mut frame = ctx.frame.to_vec();
            frame[ETH_HDR_LEN] = 0x11;
            PacketAction::Modify(frame)
        });
        let seen_by_second = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&seen_by_second);
        let dropper = link.add_packet_filter(move |ctx| {
            seen.store(u64::from(ctx.frame[ETH_HDR_LEN]), Ordering::Relaxed);
            if ctx.frame.len() > 100 {
                PacketAction::Drop
            } else {
                PacketAction::Forward
            }
        });
        assert_ne!(tagger, dropper);

        port_a.send_frame(&raw_frame(mac_a, mac_b, 60));
        assert_eq!(port_b.recv_frame().unwrap()[ETH_HDR_LEN], 0x11);
        assert_eq!(seen_by_second.load(Ordering::Relaxed), 0x11);
        port_a.send_frame(&raw_frame(mac_a, mac_b, 200));
        assert!(port_b.recv_frame().is_none());
        assert_eq!(link.stats().dropped_filter, 1);

        assert!(link.remove_packet_filter(tagger));
        assert!(!link.remove_packet_filter(tagger));
        port_a.send_frame(&raw_frame(mac_a, mac_b, 60));
        assert_eq!(port_b.recv_frame().unwrap()[ETH_HDR_LEN], 0);

        // `on_packet` replaces the whole chain, `clear_packet_filter` empties it.
        link.on_packet(|_| PacketAction::Drop);
        port_a.send_frame(&raw_frame(mac_a, mac_b, 60));
        assert!(port_b.recv_frame().is_none());
        assert_eq!(link.stats().dropped_filter, 2);
        link.clear_packet_filter();
        port_a.send_frame(&raw_frame(mac_a, mac_b, 200));
        assert!(port_b.recv_frame().is_some());
    }

    #[test]
    fn full_queues_and_hop_limit_are_counted_as_drops() {
        let fabric = Fabric::new(5);
        let mac_a = [0x02, 0, 0, 0, 0, 1];
        let mac_b = [0x02, 0, 0, 0, 0, 2];
        let a = fabric.add_endpoint("a".into(), EndpointKind::Vm, mac_a, vec![]);
        let b = fabric.add_endpoint("b".into(), EndpointKind::Vm, mac_b, vec![]);
        let port_a = fabric.attach_vm_port(a, mac_a, Arc::new(|| {}));
        let _port_b = fabric.attach_vm_port(b, mac_b, Arc::new(|| {}));
        let link = fabric.add_cable("link".into(), a, b);
        let frame = raw_frame(mac_a, mac_b, 60);

        // Nobody drains b's RX queue: frames beyond its capacity are counted, not lost silently.
        for _ in 0..MAX_RX_QUEUE_FRAMES + 3 {
            port_a.send_frame(&frame);
        }
        assert_eq!(link.stats().dropped_queue_full, 3);

        // The delayed-delivery queue is bounded as well.
        link.set_delay(Duration::from_secs(3600));
        for _ in 0..MAX_DELAYED_FRAMES + 2 {
            port_a.send_frame(&frame);
        }
        assert_eq!(link.stats().dropped_queue_full, 5);

        fabric.traverse_cable(
            link.cable_id,
            a,
            b,
            Direction::AtoB,
            frame,
            MAX_HOP_DEPTH + 1,
        );
        let stats = link.stats();
        assert_eq!(stats.dropped_hop_limit, 1);
        assert_eq!(stats.total_dropped(), 6);
        fabric.shutdown();
    }

    #[test]
    fn bandwidth_cap_is_bytes_per_second_and_the_bps_alias_matches() {
        let fabric = Fabric::new(9);
        let a = fabric.add_endpoint("a".into(), EndpointKind::Vm, [0x02, 0, 0, 0, 0, 1], vec![]);
        let b = fabric.add_endpoint("b".into(), EndpointKind::Vm, [0x02, 0, 0, 0, 0, 2], vec![]);
        let link = fabric.add_cable("link".into(), a, b);
        let caps = |fabric: &Fabric| {
            let inner = fabric.inner.lock().unwrap();
            let c = &inner.cables[link.cable_id];
            (
                c.faults_a_to_b.bandwidth_bytes_per_sec,
                c.faults_b_to_a.bandwidth_bytes_per_sec,
            )
        };

        link.set_bandwidth_bytes_per_sec(Some(125_000));
        assert_eq!(caps(&fabric), (Some(125_000), Some(125_000)));
        #[allow(deprecated)]
        link.set_bandwidth_bps(Some(1_000));
        assert_eq!(caps(&fabric), (Some(1_000), Some(1_000)));

        link.set_direction_faults(
            Direction::BtoA,
            LinkFaults::new()
                .cut(true)
                .delay(Duration::from_millis(5))
                .jitter(Duration::from_millis(1))
                .duplicate_rate(0.5)
                .mtu(Some(1400))
                .icmp_frag_needed(true)
                .bandwidth_bytes_per_sec(None),
        );
        assert_eq!(caps(&fabric), (Some(1_000), None));
        let inner = fabric.inner.lock().unwrap();
        let reverse = &inner.cables[link.cable_id].faults_b_to_a;
        assert!(reverse.cut && reverse.icmp_frag_needed);
        assert_eq!(reverse.mtu, Some(1400));
        assert_eq!(reverse.delay, Duration::from_millis(5));
    }

    /// Two VM ports joined by one cable named "link", for tests that inspect the delay queue.
    fn two_node_link(seed: u64) -> (Arc<Fabric>, Cable, Arc<FabricPort>, Arc<FabricPort>) {
        let fabric = Fabric::new(seed);
        let a = fabric.add_endpoint("a".into(), EndpointKind::Vm, MAC_A, vec![]);
        let b = fabric.add_endpoint("b".into(), EndpointKind::Vm, MAC_B, vec![]);
        let port_a = fabric.attach_vm_port(a, MAC_A, Arc::new(|| {}));
        let port_b = fabric.attach_vm_port(b, MAC_B, Arc::new(|| {}));
        let link = fabric.add_cable("link".into(), a, b);
        (fabric, link, port_a, port_b)
    }

    const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
    const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 2];

    /// Seconds from `start` until each queued frame is due, earliest first. The tests below use
    /// delays of many minutes, so host scheduling noise never matters and nothing is waited for.
    fn queued_due_secs(fabric: &Fabric, start: Instant) -> Vec<f64> {
        let st = fabric.delayed.state.lock().unwrap();
        let mut due: Vec<f64> = st
            .heap
            .iter()
            .map(|Reverse((due, ..))| due.saturating_duration_since(start).as_secs_f64())
            .collect();
        due.sort_by(f64::total_cmp);
        due
    }

    fn backlog(fabric: &Fabric, link: &Cable, dir: Direction) -> Duration {
        let mut inner = fabric.inner.lock().unwrap();
        inner.cables[link.cable_id]
            .next_free_mut(dir)
            .saturating_duration_since(Instant::now())
    }

    #[test]
    fn bandwidth_pacing_serializes_frames_at_the_configured_byte_rate() {
        let (fabric, link, port_a, _port_b) = two_node_link(1);
        link.set_bandwidth_bytes_per_sec(Some(1));
        let start = Instant::now();
        for _ in 0..3 {
            port_a.send_frame(&raw_frame(MAC_A, MAC_B, 1000));
        }
        // 1000 bytes at 1 byte/s occupy the link for 1000 s each.
        let due = queued_due_secs(&fabric, start);
        assert_eq!(due.len(), 3);
        for (due, expected) in due.iter().zip([1000.0, 2000.0, 3000.0]) {
            assert!((due - expected).abs() < 60.0, "{due} vs {expected}");
        }
        fabric.shutdown();
    }

    #[test]
    fn tail_dropped_frames_use_no_bandwidth_and_cap_changes_forget_the_backlog() {
        let (fabric, link, port_a, _port_b) = two_node_link(2);
        let frame = raw_frame(MAC_A, MAC_B, 1000);
        link.set_bandwidth_bytes_per_sec(Some(1));
        for _ in 0..MAX_DELAYED_FRAMES + 500 {
            port_a.send_frame(&frame);
        }
        assert_eq!(link.stats().dropped_queue_full, 500);
        let queued = Duration::from_secs(1000 * MAX_DELAYED_FRAMES as u64);
        let left = backlog(&fabric, &link, Direction::AtoB);
        assert!(left <= queued && left + Duration::from_secs(600) > queued);

        // Setting the same cap again keeps the backlog, every real change drops it.
        link.set_bandwidth_bytes_per_sec(Some(1));
        assert!(!backlog(&fabric, &link, Direction::AtoB).is_zero());
        link.clear_faults();
        assert!(backlog(&fabric, &link, Direction::AtoB).is_zero());

        let charge = |bytes_per_sec| {
            link.set_bandwidth_bytes_per_sec(Some(bytes_per_sec));
            fabric.delayed.state.lock().unwrap().heap.clear();
            port_a.send_frame(&frame);
            assert!(!backlog(&fabric, &link, Direction::AtoB).is_zero());
        };
        charge(1);
        link.set_bandwidth_bytes_per_sec(Some(1_000_000));
        assert!(backlog(&fabric, &link, Direction::AtoB).is_zero());
        charge(1);
        link.set_direction_faults(Direction::AtoB, LinkFaults::new());
        assert!(backlog(&fabric, &link, Direction::AtoB).is_zero());
        fabric.shutdown();
    }

    #[test]
    fn jitter_spreads_each_duplicate_copy_around_the_delay() {
        let (fabric, link, port_a, _port_b) = two_node_link(3);
        link.set_delay(Duration::from_secs(10_000));
        link.set_jitter(Duration::from_secs(5_000));
        link.set_duplicate_rate(1.0);
        let start = Instant::now();
        port_a.send_frame(&raw_frame(MAC_A, MAC_B, 60));
        let copies = queued_due_secs(&fabric, start);
        assert_eq!(copies.len(), 2);
        assert!(copies[1] - copies[0] > 1.0, "{copies:?}");

        for _ in 0..31 {
            port_a.send_frame(&raw_frame(MAC_A, MAC_B, 60));
        }
        let due = queued_due_secs(&fabric, start);
        assert_eq!(due.len(), 64);
        assert_eq!(link.stats().duplicated_frames, 32);
        assert!(due[0] >= 5_000.0 && due[63] < 15_060.0, "{due:?}");
        assert!(due[0] < 8_000.0 && due[63] > 12_000.0, "{due:?}");
        fabric.shutdown();
    }

    #[test]
    fn duplicated_frame_arrives_twice() {
        let (_fabric, link, port_a, port_b) = two_node_link(4);
        link.set_duplicate_rate(1.0);
        let frame = raw_frame(MAC_A, MAC_B, 60);
        port_a.send_frame(&frame);
        assert_eq!(port_b.recv_frame().as_ref(), Some(&frame));
        assert_eq!(port_b.recv_frame().as_ref(), Some(&frame));
        assert!(port_b.recv_frame().is_none());
    }

    #[test]
    fn frame_in_flight_is_lost_when_its_direction_is_cut() {
        let (fabric, link, _port_a, port_b) = two_node_link(5);
        let frame = raw_frame(MAC_A, MAC_B, 60);
        link.set_direction_faults(Direction::AtoB, LinkFaults::new().cut(true));
        fabric.deliver_delayed(link.cable_id, port_b.endpoint_id, 0, frame.clone());
        assert!(port_b.recv_frame().is_none());
        assert_eq!(link.stats().dropped_cut, 1);

        // A cut in the other direction does not affect it.
        link.set_direction_faults(Direction::AtoB, LinkFaults::new());
        link.set_direction_faults(Direction::BtoA, LinkFaults::new().cut(true));
        fabric.deliver_delayed(link.cable_id, port_b.endpoint_id, 0, frame);
        assert!(port_b.recv_frame().is_some());
        assert_eq!(link.stats().dropped_cut, 1);
    }

    #[test]
    fn received_frames_are_readdressed_to_the_guest_wire_mac() {
        let (fabric, _link, port_a, port_b) = two_node_link(6);
        let wire_mac = [0x52, 0x54, 0, 0, 0, 1];
        fabric.set_endpoint_wire_mac(port_b.endpoint_id, wire_mac);
        port_a.send_frame(&raw_frame(MAC_A, MAC_B, 60));
        assert_eq!(port_b.recv_frame().unwrap(), raw_frame(MAC_A, wire_mac, 60));
    }

    #[test]
    fn pmtud_errors_on_a_natted_cable_quote_the_packet_each_sender_sent() {
        let (_fabric, wan, router, server) = two_node_link(7);
        let wan_ip = Ipv4Addr::new(198, 51, 100, 1);
        let srv_ip = Ipv4Addr::new(198, 51, 100, 2);
        let lan_ip = Ipv4Addr::new(10, 0, 0, 2);
        let nat = crate::NatTable::attach(&wan, wan_ip, Direction::AtoB);
        wan.set_mtu_with_pmtud(700);
        // Checks the outer header and returns the quoted source, destination, and ports.
        let quoted = |icmp: &[u8], to: Ipv4Addr| {
            let outer = parse_ipv4(icmp).unwrap();
            assert_eq!(
                (outer.protocol, outer.dst_ip),
                (crate::packet::PROTO_ICMP, to)
            );
            let l4 = ETH_HDR_LEN + 20;
            assert_eq!(&icmp[l4..l4 + 2], &[3, 4]);
            assert_eq!(crate::packet::internet_checksum(&icmp[l4..]), 0);
            let ip = &icmp[l4 + 8..];
            assert_eq!(crate::packet::internet_checksum(&ip[..20]), 0);
            (
                Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
                Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
                u16::from_be_bytes([ip[20], ip[21]]),
                u16::from_be_bytes([ip[22], ip[23]]),
            )
        };

        // Outbound: the LAN sender sees its own address and port.
        let out = make_ipv4_udp_frame(MAC_A, MAC_B, lan_ip, srv_ip, 5000, 8080, 1000, true);
        router.send_frame(&out);
        assert!(server.recv_frame().is_none());
        let icmp = router.recv_frame().expect("error for the LAN sender");
        assert_eq!(quoted(&icmp, lan_ip), (lan_ip, srv_ip, 5000, 8080));

        // Inbound: the server sees the WAN address and port it sent to.
        let wan_port = nat.entries()[0].wan_port;
        let back = make_ipv4_udp_frame(MAC_B, MAC_A, srv_ip, wan_ip, 8080, wan_port, 1000, true);
        server.send_frame(&back);
        assert!(router.recv_frame().is_none());
        let icmp = server.recv_frame().expect("error for the server");
        assert_eq!(quoted(&icmp, srv_ip), (srv_ip, wan_ip, 8080, wan_port));
        assert_eq!(wan.stats().icmp_frag_needed_sent, 2);
    }

    #[test]
    fn six_series_switches_deliver_and_switch_pmtud_records_unicast_pcap() {
        let dir = tempfile::tempdir().unwrap();
        let pcap_path = dir.path().join("switch_pmtud.pcapng");
        let fabric = Fabric::new(99);
        fabric
            .attach_pcap(File::create(&pcap_path).unwrap())
            .unwrap();

        let mac_a = [0x02, 0, 0, 0, 0, 0x0a];
        let mac_b = [0x02, 0, 0, 0, 0, 0x0b];
        let a = fabric.add_endpoint("a".into(), EndpointKind::Vm, mac_a, vec![]);
        let b = fabric.add_endpoint("b".into(), EndpointKind::Vm, mac_b, vec![]);
        let port_a = fabric.attach_vm_port(a, mac_a, Arc::new(|| {}));
        let port_b = fabric.attach_vm_port(b, mac_b, Arc::new(|| {}));

        let mut prev = a;
        let mut first_cable = None;
        for idx in 0..6 {
            let sw = fabric.add_endpoint(format!("sw{idx}"), EndpointKind::Switch, [0; 6], vec![]);
            let c = fabric.add_cable(format!("leg{idx}"), prev, sw);
            if first_cable.is_none() {
                first_cable = Some(c);
            }
            prev = sw;
        }
        let _last = fabric.add_cable("leg6".into(), prev, b);

        // Small frame traverses all 6 switches and 7 cables
        let small = make_ipv4_udp_frame(
            mac_a,
            mac_b,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            1111,
            2222,
            16,
            true,
        );
        port_a.send_frame(&small);
        assert!(port_b.recv_frame().is_some());

        // Enforce MTU 200 with PMTUD on leg0 (VM -> Switch): reply source MAC must be mac_b (not [0; 6])
        let leg0 = first_cable.unwrap();
        leg0.set_mtu_with_pmtud(200);
        let big = make_ipv4_udp_frame(
            mac_a,
            mac_b,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            1111,
            2222,
            400,
            true,
        );
        port_a.send_frame(&big);
        let icmp_reply = port_a.recv_frame().expect("received PMTUD ICMP reply");
        let (dst, src, _) = parse_ethernet(&icmp_reply).unwrap();
        assert_eq!(dst, mac_a);
        assert_eq!(src, mac_b);

        // Oversized IPv6 frame is also dropped by set_mtu
        let mut ipv6 = vec![0u8; ETH_HDR_LEN + 250];
        ipv6[0..6].copy_from_slice(&mac_b);
        ipv6[6..12].copy_from_slice(&mac_a);
        ipv6[12..14].copy_from_slice(&crate::packet::ETH_IPV6.to_be_bytes());
        ipv6[14] = 0x60;
        port_a.send_frame(&ipv6);
        assert_eq!(leg0.stats().dropped_mtu, 2);

        fabric.flush_pcap().unwrap();
        let pcap_data = std::fs::read(&pcap_path).unwrap();
        assert!(pcap_data.windows(6).any(|w| w == b":pmtud"));
    }

    #[test]
    fn multi_cable_router_isolates_lan_switch_arp_and_unicast_from_wan() {
        let fabric = Fabric::new(11);
        let c_mac = [0x02, 0, 0, 0, 0, 1];
        let r_mac = [0x02, 0, 0, 0, 0, 2];
        let s_mac = [0x02, 0, 0, 0, 0, 3];

        let client = fabric.add_endpoint(
            "client".into(),
            EndpointKind::Vm,
            c_mac,
            vec![SubnetIp {
                ip: Ipv4Addr::new(10, 10, 0, 2),
                prefix_len: 24,
            }],
        );
        let sw = fabric.add_endpoint("lan-sw".into(), EndpointKind::Switch, [0; 6], vec![]);
        let router = fabric.add_endpoint(
            "router".into(),
            EndpointKind::Vm,
            r_mac,
            vec![
                SubnetIp {
                    ip: Ipv4Addr::new(10, 10, 0, 1),
                    prefix_len: 24,
                },
                SubnetIp {
                    ip: Ipv4Addr::new(10, 20, 0, 1),
                    prefix_len: 24,
                },
            ],
        );
        let server = fabric.add_endpoint(
            "server".into(),
            EndpointKind::Vm,
            s_mac,
            vec![SubnetIp {
                ip: Ipv4Addr::new(10, 20, 0, 2),
                prefix_len: 24,
            }],
        );

        let c_port = fabric.attach_vm_port(client, c_mac, Arc::new(|| {}));
        let r_port = fabric.attach_vm_port(router, r_mac, Arc::new(|| {}));
        let _s_port = fabric.attach_vm_port(server, s_mac, Arc::new(|| {}));

        let _access = fabric.add_cable("access".into(), client, sw);
        let uplink = fabric.add_cable("uplink".into(), sw, router);
        let wan = fabric.add_cable("wan".into(), router, server);

        // Even with cold switch mac_table:
        // 1) Router unicast to client goes ONLY on uplink, zero frames on wan
        let unicast_to_client = make_ipv4_udp_frame(
            r_mac,
            c_mac,
            Ipv4Addr::new(10, 10, 0, 1),
            Ipv4Addr::new(10, 10, 0, 2),
            80,
            50000,
            10,
            false,
        );
        r_port.send_frame(&unicast_to_client);
        assert!(c_port.recv_frame().is_some());
        assert_eq!(wan.stats().total_frames(), 0);

        // 2) Router ARP for WAN server goes ONLY on wan, zero extra frames on uplink
        let uplink_before = uplink.stats().total_frames();
        let arp_wan = make_arp_request(
            r_mac,
            Ipv4Addr::new(10, 20, 0, 1),
            Ipv4Addr::new(10, 20, 0, 2),
        );
        r_port.send_frame(&arp_wan);
        assert_eq!(uplink.stats().total_frames(), uplink_before);
        assert_eq!(wan.stats().total_frames(), 1);

        // SubnetIp::contains and set_direction_faults clamping
        let all = SubnetIp {
            ip: Ipv4Addr::new(0, 0, 0, 0),
            prefix_len: 0,
        };
        let host = SubnetIp {
            ip: Ipv4Addr::new(10, 0, 0, 9),
            prefix_len: 32,
        };
        assert!(all.contains(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(host.contains(Ipv4Addr::new(10, 0, 0, 9)));
        assert!(!host.contains(Ipv4Addr::new(10, 0, 0, 8)));

        wan.set_direction_faults(
            Direction::AtoB,
            LinkFaults {
                drop_rate: 4.2,
                duplicate_rate: f64::NAN,
                ..LinkFaults::default()
            },
        );
        let inner = fabric.inner.lock().unwrap();
        assert_eq!(inner.cables[wan.cable_id].faults_a_to_b.drop_rate, 1.0);
        assert_eq!(inner.cables[wan.cable_id].faults_a_to_b.duplicate_rate, 0.0);
    }

    /// Reports fabric throughput with 1 to 8 isolated node pairs sending at once, to judge
    /// whether the single `Fabric::inner` mutex limits a lab. Run it with:
    /// `cargo test --release -p wirebench --lib fabric_lock_contention -- --ignored --nocapture`
    #[test]
    #[ignore = "measurement, not an assertion"]
    fn fabric_lock_contention_report() {
        const FRAMES_PER_PAIR: u32 = 200_000;
        for pairs in [1u8, 2, 4, 8] {
            let fabric = Fabric::new(1);
            let ports: Vec<_> = (0..pairs)
                .map(|pair| {
                    let mac_a = [0x02, 0, 0, 0, 1, pair];
                    let mac_b = [0x02, 0, 0, 0, 2, pair];
                    let a =
                        fabric.add_endpoint(format!("a{pair}"), EndpointKind::Vm, mac_a, vec![]);
                    let b =
                        fabric.add_endpoint(format!("b{pair}"), EndpointKind::Vm, mac_b, vec![]);
                    fabric.add_cable(format!("link{pair}"), a, b);
                    (
                        fabric.attach_vm_port(a, mac_a, Arc::new(|| {})),
                        fabric.attach_vm_port(b, mac_b, Arc::new(|| {})),
                        raw_frame(mac_a, mac_b, 1514),
                    )
                })
                .collect();
            let started = Instant::now();
            std::thread::scope(|scope| {
                for (tx, rx, frame) in &ports {
                    scope.spawn(move || {
                        for _ in 0..FRAMES_PER_PAIR {
                            tx.send_frame(frame);
                            assert!(rx.recv_frame().is_some());
                        }
                    });
                }
            });
            let elapsed = started.elapsed();
            let frames = f64::from(FRAMES_PER_PAIR) * f64::from(pairs);
            println!(
                "pairs={pairs} total={:.0} kframes/s ({:.2} Gbit/s at 1514 B)",
                frames / elapsed.as_secs_f64() / 1e3,
                frames * 1514.0 * 8.0 / elapsed.as_secs_f64() / 1e9,
            );
        }
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn subnet(ip: u32, prefix_len: u8) -> SubnetIp {
            SubnetIp {
                ip: Ipv4Addr::from(ip),
                prefix_len,
            }
        }

        proptest! {
            /// `contains` agrees with comparing the leading `prefix_len` bits in 64-bit space.
            #[test]
            fn subnet_contains_compares_exactly_the_prefix_bits(
                ip in any::<u32>(),
                other in any::<u32>(),
                prefix_len in 0u8..=32,
            ) {
                let host_bits = 32 - u32::from(prefix_len);
                let expected = (u64::from(ip) >> host_bits) == (u64::from(other) >> host_bits);
                prop_assert_eq!(subnet(ip, prefix_len).contains(Ipv4Addr::from(other)), expected);
            }

            /// The laws proved in `proofs/WirebenchProofs/Subnet.lean`, checked on the Rust code.
            #[test]
            fn subnet_contains_is_reflexive_symmetric_and_monotone_in_the_prefix(
                ip in any::<u32>(),
                flip in any::<u32>(),
                long in 0u8..=32,
                short in 0u8..=32,
            ) {
                let (short, long) = (short.min(long), short.max(long));
                // Addresses that share a random number of leading bits with `ip`.
                let other = ip ^ flip.checked_shr(u32::from(long)).unwrap_or(0);
                prop_assert!(subnet(ip, long).contains(Ipv4Addr::from(ip)));
                prop_assert!(subnet(ip, 0).contains(Ipv4Addr::from(flip)));
                prop_assert_eq!(subnet(ip, 32).contains(Ipv4Addr::from(flip)), ip == flip);
                prop_assert_eq!(
                    subnet(ip, long).contains(Ipv4Addr::from(other)),
                    subnet(other, long).contains(Ipv4Addr::from(ip))
                );
                prop_assert!(subnet(ip, long).contains(Ipv4Addr::from(other)));
                prop_assert!(subnet(ip, short).contains(Ipv4Addr::from(other)));
            }

            /// The per-cable PRNG stays in `[0, 1)` and replays identically from one seed.
            #[test]
            fn cable_prng_is_deterministic_and_stays_in_the_unit_interval(seed in any::<u64>()) {
                let draws = |seed: u64| -> Vec<f64> {
                    let fabric = Fabric::new(seed);
                    let a = fabric.add_endpoint("a".into(), EndpointKind::Vm, [2, 0, 0, 0, 0, 1], vec![]);
                    let b = fabric.add_endpoint("b".into(), EndpointKind::Vm, [2, 0, 0, 0, 0, 2], vec![]);
                    let link = fabric.add_cable("link".into(), a, b);
                    let mut inner = fabric.inner.lock().unwrap();
                    (0..32).map(|_| inner.cables[link.cable_id].next_f64()).collect()
                };
                let first = draws(seed);
                prop_assert!(first.iter().all(|x| (0.0..1.0).contains(x)));
                prop_assert_eq!(first, draws(seed));
            }
        }
    }
}

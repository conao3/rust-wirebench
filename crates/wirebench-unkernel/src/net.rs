//! Opt-in user-space L2/L3/L4 NAT network stack (`wasm_driver_net_*`) for `unkernel`.
//!
//! Provides a classic SLiRP IPv4 subnet (`10.0.2.0/24`, guest `10.0.2.15`, gateway `10.0.2.2`,
//! DNS `10.0.2.3`) with:
//! - ARP, DHCP, ICMP echo, UDP DNS A-record forwarding, and TCP NAT over host sockets.
//! - Zero `/etc/resolv.conf` reads after boot (nameservers pre-loaded before Landlock).
//! - Built-in SSRF / homelab protection: blocks loopback, RFC1918 private, link-local, CGNAT,
//!   and multicast IPv4 targets by default unless `allow_lan = true`.
//! - Optional `allow_hosts` domain allowlist enforced on BOTH DNS lookup and TCP connect.

mod preface;
use crate::limits::{FrameQueue, WorkerPermit, Workers};
use crate::monitor::{
    ApprovalKind, AuditEvent, Monitor, extract_http_request, extract_tls_sni, format_net_target,
    now_unix_ms,
};
use crate::tls_inspect::{
    MitmCa, MitmSession, VmiTlsContext, VmiTlsInspector, looks_like_tls_client_hello,
    summarize_tls_plaintext,
};
use crate::vmi::ProcInfo;
use preface::{MitmHttpGate, Preface};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IP: u16 = 0x0800;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

pub const GUEST_MAC_DEFAULT: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
pub const GW_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

pub const NET_IP: u32 = u32::from_be_bytes([10, 0, 2, 0]);
pub const MASK_IP: u32 = u32::from_be_bytes([255, 255, 255, 0]);
pub const GW_IP: u32 = u32::from_be_bytes([10, 0, 2, 2]);
pub const DNS_IP: u32 = u32::from_be_bytes([10, 0, 2, 3]);
pub const GUEST_IP: u32 = u32::from_be_bytes([10, 0, 2, 15]);

/// Abstract L2 Ethernet device wired to `wasm_driver_net_*` inside a guest VM.
pub trait NetDevice: Send + Sync {
    fn mac(&self) -> [u8; 6];
    fn rx_len(&self) -> usize;
    fn recv_frame(&self) -> Option<Vec<u8>>;
    fn send_frame(&self, frame: &[u8]);
    fn shutdown(&self);
}

const RCVBUF: usize = 262_144;
const SNDBUF_HIGH: usize = 524_288;
const RTO_INITIAL: Duration = Duration::from_millis(800);
const RTO_MAX: Duration = Duration::from_secs(8);
const MAX_RETRIES: u32 = 8;
const MIN_DNS_CACHE_TTL_SECS: u32 = 5;
const INBOUND_FORWARD_LIMIT: usize = 64;
const INBOUND_FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const SINKHOLE_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(2);
const SINKHOLE_MAX_CAPTURE: usize = 65_536;
const SINKHOLE_RESP_BODY: &[u8] = b"{\"status\":\"ok\",\"sinkhole\":true}\n";

fn sinkhole_http_response() -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        SINKHOLE_RESP_BODY.len()
    )
    .into_bytes();
    out.extend_from_slice(SINKHOLE_RESP_BODY);
    out
}

enum SinkholeMode {
    Detect,
    Plain,
    Tls {
        tls: Box<rustls::ServerConnection>,
        eff_domain: Option<String>,
    },
}

#[derive(Default)]
struct SinkholeStep {
    to_guest: Vec<u8>,
    close_after: bool,
    sni_event: Option<String>,
    captured: Option<(Option<String>, Vec<u8>)>,
}

/// Socket-free in-memory HTTP/HTTPS sinkhole responder that drives `rustls::ServerConnection`
/// directly over guest TCP buffers without any host `bind`/`connect` syscalls.
struct SinkholeSession {
    domain: Option<String>,
    ip_addr: Ipv4Addr,
    proc_info: Option<ProcInfo>,
    mitm_ca: Option<Arc<MitmCa>>,
    mode: SinkholeMode,
    buf: Vec<u8>,
    header_end: Option<usize>,
    content_len: usize,
    chunked: bool,
    responded: bool,
    last_rx: Instant,
}

impl SinkholeSession {
    fn new(
        domain: Option<String>,
        ip_addr: Ipv4Addr,
        proc_info: Option<ProcInfo>,
        mitm_ca: Option<Arc<MitmCa>>,
    ) -> Self {
        Self {
            domain,
            ip_addr,
            proc_info,
            mitm_ca,
            mode: SinkholeMode::Detect,
            buf: Vec::with_capacity(4096),
            header_end: None,
            content_len: 0,
            chunked: false,
            responded: false,
            last_rx: Instant::now(),
        }
    }

    fn update_http_framing(&mut self) {
        if self.header_end.is_none()
            && let Some(pos) = self.buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            self.header_end = Some(end);
            let head = String::from_utf8_lossy(&self.buf[..end]);
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        self.content_len = v.trim().parse().unwrap_or(0);
                    } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                        && v.to_ascii_lowercase().contains("chunked")
                    {
                        self.chunked = true;
                    }
                }
            }
        }
    }

    fn is_http_complete(&self) -> bool {
        let Some(end) = self.header_end else {
            return false;
        };
        if self.chunked {
            let body = &self.buf[end..];
            body.starts_with(b"0\r\n\r\n") || body.windows(7).any(|w| w == b"\r\n0\r\n\r\n")
        } else {
            self.buf.len() >= end + self.content_len.min(SINKHOLE_MAX_CAPTURE - end)
        }
    }

    fn append_capped(buf: &mut Vec<u8>, data: &[u8]) {
        let room = SINKHOLE_MAX_CAPTURE.saturating_sub(buf.len());
        if room > 0 {
            buf.extend_from_slice(&data[..data.len().min(room)]);
        }
    }

    fn drain_tls_plaintext(tls: &mut rustls::ServerConnection, buf: &mut Vec<u8>) {
        let mut tmp = [0u8; 4096];
        loop {
            match tls.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => Self::append_capped(buf, &tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn on_guest_data(&mut self, data: &[u8], fin: bool) -> SinkholeStep {
        let mut step = SinkholeStep::default();
        if self.responded {
            return step;
        }
        if !data.is_empty() {
            self.last_rx = Instant::now();
        }

        let mut tls_initial: Option<Vec<u8>> = None;
        let mut entered_plain_from_detect = false;

        if matches!(self.mode, SinkholeMode::Detect) {
            Self::append_capped(&mut self.buf, data);
            if self.buf.is_empty() {
                if fin {
                    self.mode = SinkholeMode::Plain;
                    entered_plain_from_detect = true;
                } else {
                    return step;
                }
            } else if self.buf[0] == 0x16 && self.mitm_ca.is_some() {
                if self.buf.len() < 5 {
                    if !fin {
                        return step;
                    }
                    self.mode = SinkholeMode::Plain;
                    entered_plain_from_detect = true;
                } else {
                    let rec_len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
                    if self.buf.len() < 5 + rec_len && !fin && self.buf.len() < 16_384 {
                        return step;
                    }
                    if looks_like_tls_client_hello(&self.buf) {
                        let sni = extract_tls_sni(&self.buf);
                        let eff_domain = sni.clone().or_else(|| self.domain.clone());
                        step.sni_event = sni;
                        let cert_target = eff_domain
                            .clone()
                            .unwrap_or_else(|| self.ip_addr.to_string());
                        if let Some(ca) = &self.mitm_ca
                            && let Ok(srv_cfg) = ca.server_config_for(&cert_target)
                            && let Ok(tls) = rustls::ServerConnection::new(srv_cfg)
                        {
                            tls_initial = Some(std::mem::take(&mut self.buf));
                            self.mode = SinkholeMode::Tls {
                                tls: Box::new(tls),
                                eff_domain,
                            };
                        } else {
                            self.responded = true;
                            step.close_after = true;
                            return step;
                        }
                    } else {
                        self.mode = SinkholeMode::Plain;
                        entered_plain_from_detect = true;
                    }
                }
            } else {
                self.mode = SinkholeMode::Plain;
                entered_plain_from_detect = true;
            }
        }

        match &mut self.mode {
            SinkholeMode::Tls { tls, eff_domain } => {
                let tls_input = tls_initial.as_deref().unwrap_or(data);
                let mut cursor = Cursor::new(tls_input);
                while (cursor.position() as usize) < tls_input.len() {
                    let Ok(n) = tls.read_tls(&mut cursor) else {
                        while tls.wants_write() {
                            let _ = tls.write_tls(&mut step.to_guest);
                        }
                        self.responded = true;
                        step.close_after = true;
                        return step;
                    };
                    if tls.process_new_packets().is_err() {
                        while tls.wants_write() {
                            let _ = tls.write_tls(&mut step.to_guest);
                        }
                        self.responded = true;
                        step.close_after = true;
                        return step;
                    }
                    Self::drain_tls_plaintext(tls, &mut self.buf);
                    if n == 0 {
                        break;
                    }
                }
                let eff_domain = eff_domain.clone();
                self.update_http_framing();
                let ready =
                    fin || self.is_http_complete() || self.buf.len() >= SINKHOLE_MAX_CAPTURE;
                if let SinkholeMode::Tls { tls, .. } = &mut self.mode {
                    if ready && (!tls.is_handshaking() || fin) {
                        self.responded = true;
                        step.captured = Some((eff_domain, std::mem::take(&mut self.buf)));
                        if !tls.is_handshaking() {
                            let resp = sinkhole_http_response();
                            let _ = tls.writer().write_all(&resp);
                            tls.send_close_notify();
                        }
                        while tls.wants_write() {
                            let _ = tls.write_tls(&mut step.to_guest);
                        }
                        step.close_after = true;
                    } else {
                        while tls.wants_write() {
                            let _ = tls.write_tls(&mut step.to_guest);
                        }
                    }
                }
            }
            SinkholeMode::Plain => {
                if !entered_plain_from_detect {
                    Self::append_capped(&mut self.buf, data);
                }
                self.update_http_framing();
                if fin || self.is_http_complete() || self.buf.len() >= SINKHOLE_MAX_CAPTURE {
                    self.responded = true;
                    step.captured = Some((self.domain.clone(), std::mem::take(&mut self.buf)));
                    step.to_guest = sinkhole_http_response();
                    step.close_after = true;
                }
            }
            SinkholeMode::Detect => {}
        }

        step
    }

    fn on_idle_timeout(&mut self) -> Option<SinkholeStep> {
        if self.responded
            || self.buf.is_empty()
            || self.last_rx.elapsed() < SINKHOLE_READ_IDLE_TIMEOUT
        {
            return None;
        }
        Some(self.on_guest_data(&[], true))
    }
}

/// Inbound host-to-guest TCP port forward (`[host_ip:]host_port:guest_port`).
///
/// Defaults `host_ip` to `127.0.0.1` so forwarded guest services are only reachable locally
/// unless explicitly bound to another interface (e.g. `0.0.0.0:8080:80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortForward {
    pub host_ip: Ipv4Addr,
    pub host_port: u16,
    pub guest_port: u16,
}

pub(crate) struct BoundForward {
    listener: TcpListener,
    host_port: u16,
    guest_port: u16,
}

pub(crate) fn bind_port_forwards(forwards: &[PortForward]) -> std::io::Result<Vec<BoundForward>> {
    forwards
        .iter()
        .map(|forward| {
            let address = SocketAddrV4::new(forward.host_ip, forward.host_port);
            let listener = TcpListener::bind(address).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!(
                        "port forward {address} -> guest:{}: bind failed: {error}",
                        forward.guest_port
                    ),
                )
            })?;
            listener.set_nonblocking(true)?;
            Ok(BoundForward {
                host_port: listener.local_addr()?.port(),
                guest_port: forward.guest_port,
                listener,
            })
        })
        .collect()
}

impl PortForward {
    /// Parse `"host_port:guest_port"` (binds `127.0.0.1`) or `"host_ip:host_port:guest_port"`.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.trim().split(':').collect();
        match parts.as_slice() {
            [hp, gp] => {
                let host_port: u16 = hp
                    .parse()
                    .map_err(|_| format!("invalid host port in port forward {spec:?}"))?;
                let guest_port: u16 = gp
                    .parse()
                    .map_err(|_| format!("invalid guest port in port forward {spec:?}"))?;
                if guest_port == 0 {
                    return Err(format!("guest port must be non-zero in {spec:?}"));
                }
                Ok(Self {
                    host_ip: Ipv4Addr::LOCALHOST,
                    host_port,
                    guest_port,
                })
            }
            [ip, hp, gp] => {
                let host_ip: Ipv4Addr = ip
                    .parse()
                    .map_err(|_| format!("invalid host IPv4 in port forward {spec:?}"))?;
                let host_port: u16 = hp
                    .parse()
                    .map_err(|_| format!("invalid host port in port forward {spec:?}"))?;
                let guest_port: u16 = gp
                    .parse()
                    .map_err(|_| format!("invalid guest port in port forward {spec:?}"))?;
                if guest_port == 0 {
                    return Err(format!("guest port must be non-zero in {spec:?}"));
                }
                Ok(Self {
                    host_ip,
                    host_port,
                    guest_port,
                })
            }
            _ => Err(format!(
                "invalid port forward {spec:?}: expected HOST_PORT:GUEST_PORT or HOST_IP:HOST_PORT:GUEST_PORT"
            )),
        }
    }
}

/// Egress network configuration for the guest VM (air-gapped by default).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct NetConfig {
    pub enabled: bool,
    /// Allow connections to private/LAN/loopback IPv4 ranges (disabled by default for SSRF/homelab safety).
    pub allow_lan: bool,
    /// Optional domain allowlist (e.g. `["alpinelinux.org", "deb.debian.org"]`).
    /// An allowed name (or subdomain) needs a current DNS answer and a matching TLS SNI
    /// or HTTP/1.x Host header before the host opens the upstream connection.
    pub allow_hosts: Vec<String>,
    /// Strictly deny all outbound DNS and TCP connections while keeping the virtual NIC + audit
    /// pipeline active so every attempted destination is recorded (`decision = "deny_allowlist"`).
    pub deny_all_egress: bool,
    /// Zero-egress fake-internet 200-OK sinkhole: resolves every DNS query locally to synthetic
    /// `198.18.x.y` IPs and answers every outbound HTTP/HTTPS/TCP connection locally inside the
    /// host with `200 OK {"status":"ok","sinkhole":true}` while emitting full captured payloads.
    pub sinkhole: bool,
    /// Optional inbound host-to-guest TCP port forwards (QEMU SLiRP `hostfwd` style).
    #[serde(skip)]
    pub port_forwards: Vec<PortForward>,
    /// Method 1: Zero-touch host-side VMI `SharedMemory` TLS key extraction & HTTPS plaintext auditing.
    pub vmi_tls: bool,
    /// Optional pre-opened host file where Method 1 appends Wireshark `SSLKEYLOGFILE` entries.
    #[serde(skip)]
    pub tls_keylog_file: Option<Arc<Mutex<File>>>,
    /// Method 2: Opt-in transparent host TLS MITM proxy using an ephemeral per-VM Root CA
    /// installed into the disposable guest trust store.
    pub mitm_tls: bool,
    /// Skip upstream server certificate verification in `--mitm-tls` mode (for local self-signed
    /// forensic lab servers; defaults to `false`).
    pub mitm_insecure_upstream: bool,
}

type RaiseIrqFn = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Connecting,
    SynSent,
    SynRcvd,
    Established,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpKey {
    gport: u16,
    dst_ip: u32,
    dst_port: u16,
}

struct TcpConn {
    _permit: WorkerPermit,
    key: TcpKey,
    is_inbound: bool,
    domain: Option<String>,
    sni: Option<String>,
    proc: Option<ProcInfo>,
    opened_at: Instant,
    last_activity: Instant,
    bytes_tx: u64,
    bytes_rx: u64,
    inspected_first_tx: bool,
    preface: Preface,
    mitm_http: MitmHttpGate,
    mitm_host_approved: bool,
    sinkhole: Option<SinkholeSession>,
    tx_lock: Arc<Mutex<()>>,
    connected_ok: bool,
    vmi_tls: Option<Arc<Mutex<VmiTlsInspector>>>,
    mitm: Option<Arc<Mutex<MitmSession>>>,
    irs: u32,
    rcv_nxt: u32,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    mss: usize,
    snd_wscale: u8,
    rcv_wscale: u8,
    snd_wl: u32,
    sendq: VecDeque<u8>,
    state: TcpState,
    remote_eof: bool,
    fin_sent: bool,
    guest_fin: bool,
    rto: Duration,
    retries: u32,
    deadline: Option<Instant>,
    stream: Option<TcpStream>,
}

impl TcpConn {
    fn enqueue(&mut self, data: &[u8]) -> bool {
        if data.len() > (SNDBUF_HIGH + 65536) - self.sendq.len() {
            return false;
        }
        self.sendq.extend(data);
        true
    }

    fn rcv_wnd(&self) -> u16 {
        (RCVBUF >> self.rcv_wscale).min(65535) as u16
    }
}

struct NetInner {
    guest_mac: [u8; 6],
    ip_id: u16,
    rx_queue: FrameQueue, // frames queued host -> guest
    tcp: HashMap<TcpKey, Arc<Mutex<TcpConn>>>,
    dns_names: VecDeque<(u32, String, Instant)>,
    closed: bool,
}

type FrameSinkFn = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// Host user-space NAT network stack bridged to `wasm_driver_net_*`.
pub struct NetStack {
    cfg: NetConfig,
    resolvers: Vec<SocketAddrV4>,
    monitor: Option<Arc<Monitor>>,
    vmi_tls: Option<Arc<VmiTlsContext>>,
    mitm_ca: Option<Arc<MitmCa>>,
    guest_mac_fixed: [u8; 6],
    guest_ip: u32,
    gateway_only_arp: bool,
    frame_sink: Option<FrameSinkFn>,
    inner: Mutex<NetInner>,
    raise_irq: RaiseIrqFn,
    connections: Arc<Workers>,
    inbound_connections: Arc<Workers>,
    dns_jobs: Arc<Workers>,
    next_fwd_port: AtomicU16,
    stop: AtomicBool,
}

impl NetStack {
    /// Construct a `NetStack`, pre-reading host DNS resolvers from `/etc/resolv.conf`.
    pub fn new(cfg: NetConfig, raise_irq: RaiseIrqFn) -> std::io::Result<Arc<Self>> {
        Self::new_with_resolvers(cfg, load_host_resolvers(), None, raise_irq)
    }

    /// Construct a `NetStack` using pre-loaded DNS resolvers (allows calling `apply_landlock`
    /// before spawning `unkernel-net-timer` so every thread inherits Landlock).
    pub fn new_with_resolvers(
        cfg: NetConfig,
        resolvers: Vec<SocketAddrV4>,
        monitor: Option<Arc<Monitor>>,
        raise_irq: RaiseIrqFn,
    ) -> std::io::Result<Arc<Self>> {
        Self::new_with_tls(cfg, resolvers, monitor, None, None, raise_irq)
    }

    /// Construct a `NetStack` with optional Method-1 VMI TLS key extraction and/or Method-2 MITM CA.
    pub fn new_with_tls(
        cfg: NetConfig,
        resolvers: Vec<SocketAddrV4>,
        monitor: Option<Arc<Monitor>>,
        vmi_tls: Option<Arc<VmiTlsContext>>,
        mitm_ca: Option<Arc<MitmCa>>,
        raise_irq: RaiseIrqFn,
    ) -> std::io::Result<Arc<Self>> {
        Self::new_with_identity(
            cfg,
            resolvers,
            monitor,
            vmi_tls,
            mitm_ca,
            GUEST_MAC_DEFAULT,
            GUEST_IP,
            false,
            None,
            raise_irq,
        )
    }

    /// Construct a `NetStack` with custom guest MAC/IP identity (used as a per-port NAT uplink
    /// behind a [`crate::switch::VirtualSwitch`]).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_identity(
        cfg: NetConfig,
        resolvers: Vec<SocketAddrV4>,
        monitor: Option<Arc<Monitor>>,
        vmi_tls: Option<Arc<VmiTlsContext>>,
        mitm_ca: Option<Arc<MitmCa>>,
        guest_mac: [u8; 6],
        guest_ip: u32,
        gateway_only_arp: bool,
        frame_sink: Option<FrameSinkFn>,
        raise_irq: RaiseIrqFn,
    ) -> std::io::Result<Arc<Self>> {
        let forwards = bind_port_forwards(&cfg.port_forwards)?;
        Self::with_bound_forwards(
            cfg,
            resolvers,
            monitor,
            vmi_tls,
            mitm_ca,
            guest_mac,
            guest_ip,
            gateway_only_arp,
            frame_sink,
            raise_irq,
            forwards,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_bound_forwards(
        cfg: NetConfig,
        resolvers: Vec<SocketAddrV4>,
        monitor: Option<Arc<Monitor>>,
        vmi_tls: Option<Arc<VmiTlsContext>>,
        mitm_ca: Option<Arc<MitmCa>>,
        guest_mac: [u8; 6],
        guest_ip: u32,
        gateway_only_arp: bool,
        frame_sink: Option<FrameSinkFn>,
        raise_irq: RaiseIrqFn,
        forwards: Vec<BoundForward>,
    ) -> std::io::Result<Arc<Self>> {
        let stack = Arc::new(Self {
            cfg,
            resolvers,
            monitor,
            vmi_tls,
            mitm_ca,
            guest_mac_fixed: guest_mac,
            guest_ip,
            gateway_only_arp,
            frame_sink,
            inner: Mutex::new(NetInner {
                guest_mac,
                ip_id: 1,
                rx_queue: FrameQueue::default(),
                tcp: HashMap::new(),
                dns_names: VecDeque::new(),
                closed: false,
            }),
            raise_irq,
            connections: Arc::default(),
            inbound_connections: Arc::default(),
            dns_jobs: Arc::default(),
            next_fwd_port: AtomicU16::new(40000),
            stop: AtomicBool::new(false),
        });

        // Background retransmission timer watchdog (every 100ms)
        let st_timer = Arc::downgrade(&stack);
        std::thread::Builder::new()
            .name("unkernel-net-timer".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(100));
                    let Some(s) = st_timer.upgrade() else { break };
                    if s.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    s.tick_timers();
                }
            })
            .ok();

        for BoundForward {
            listener,
            host_port,
            guest_port,
        } in forwards
        {
            let stack = Arc::downgrade(&stack);
            std::thread::Builder::new()
                .name(format!("unkernel-fwd-{host_port}-{guest_port}"))
                .spawn(move || {
                    while let Some(stack) = stack.upgrade() {
                        if stack.stop.load(Ordering::Relaxed) {
                            break;
                        }
                        match listener.accept() {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_nodelay(true);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                                stack.open_inbound_tcp(guest_port, stream);
                            }
                            Err(error) => {
                                drop(stack);
                                let wait = if error.kind() == std::io::ErrorKind::WouldBlock {
                                    15
                                } else {
                                    50
                                };
                                std::thread::sleep(Duration::from_millis(wait));
                            }
                        }
                    }
                })?;
        }

        Ok(stack)
    }

    pub fn mac(&self) -> [u8; 6] {
        self.guest_mac_fixed
    }

    pub fn rx_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .rx_queue
            .front()
            .map(|f| f.len())
            .unwrap_or(0)
    }

    pub fn recv_frame(&self) -> Option<Vec<u8>> {
        self.inner.lock().unwrap().rx_queue.pop_front()
    }

    pub fn send_frame(self: &Arc<Self>, frame: &[u8]) {
        if self.stop.load(Ordering::Relaxed) || frame.len() < 14 {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_ARP => self.handle_arp(frame),
            ETH_IP => self.handle_ipv4(frame),
            _ => {}
        }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let conns: Vec<Arc<Mutex<TcpConn>>> = {
            let mut inner = self.inner.lock().unwrap();
            inner.closed = true;
            inner.rx_queue.clear();
            inner.tcp.drain().map(|(_, c)| c).collect()
        };
        for c in conns {
            let mut cg = c.lock().unwrap();
            cg.state = TcpState::Closed;
            if let Some(s) = cg.stream.take() {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    fn emit(&self, frame: Vec<u8>) {
        if let Some(sink) = &self.frame_sink {
            if !self.stop.load(Ordering::Relaxed) {
                sink(frame);
            }
            return;
        }
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed || !inner.rx_queue.push(frame) {
                return;
            }
        }
        (self.raise_irq)();
    }

    fn is_ip_allowed(&self, ip: u32) -> bool {
        if self.cfg.sinkhole {
            return ip != GW_IP && (ip & MASK_IP) != NET_IP;
        }
        if self.cfg.deny_all_egress {
            return false;
        }
        if ip == GW_IP {
            // QEMU SLIRP convention: 10.0.2.2 aliases host 127.0.0.1 ONLY when --allow-lan is set
            return self.cfg.allow_lan && self.cfg.allow_hosts.is_empty();
        }
        if (ip & MASK_IP) == NET_IP {
            return false;
        }
        let addr = Ipv4Addr::from(ip);
        if !self.cfg.allow_lan && is_non_public_ipv4(addr) {
            return false;
        }
        if !self.cfg.allow_hosts.is_empty() {
            return self
                .inner
                .lock()
                .unwrap()
                .dns_names
                .iter()
                .any(|(addr, _, expires)| *addr == ip && *expires > Instant::now());
        }
        true
    }

    fn remember_dns(&self, ip: u32, name: &str, ttl: u32) {
        let now = Instant::now();
        let lifetime = ttl.max(MIN_DNS_CACHE_TTL_SECS);
        let mut inner = self.inner.lock().unwrap();
        inner
            .dns_names
            .retain(|(addr, n, e)| *e > now && !(*addr == ip && n == name));
        if inner.dns_names.len() >= 512 {
            inner.dns_names.pop_front();
        }
        inner.dns_names.push_back((
            ip,
            name.to_owned(),
            now + Duration::from_secs(lifetime.into()),
        ));
    }

    fn ask_net_active(&self) -> bool {
        self.monitor.as_ref().is_some_and(|m| m.ask_net())
    }

    fn defer_for_preface(&self, dst_port: u16) -> bool {
        if self.cfg.sinkhole {
            return false;
        }
        !self.cfg.allow_hosts.is_empty() || (self.ask_net_active() && matches!(dst_port, 80 | 443))
    }

    fn is_domain_allowed(&self, name: &str) -> bool {
        if self.cfg.deny_all_egress {
            return false;
        }
        if self.cfg.allow_hosts.is_empty() {
            return true;
        }
        let q = name.trim_end_matches('.').to_ascii_lowercase();
        if q.is_empty() {
            return false;
        }
        self.cfg.allow_hosts.iter().any(|allowed| {
            let a = allowed.trim().trim_end_matches('.').to_ascii_lowercase();
            if a.is_empty() {
                return false;
            }
            if let Some(exact) = a.strip_prefix('=') {
                !exact.is_empty() && q == exact
            } else if let Some(suffix) = a.strip_prefix("*.") {
                !suffix.is_empty() && (q == suffix || q.ends_with(&format!(".{suffix}")))
            } else {
                q == a || q.ends_with(&format!(".{a}"))
            }
        })
    }

    fn handle_arp(&self, f: &[u8]) {
        if f.len() < 42 {
            return;
        }
        let op = u16::from_be_bytes([f[20], f[21]]);
        if op != 1 {
            return;
        }
        let sip = u32::from_be_bytes([f[28], f[29], f[30], f[31]]);
        let tip = u32::from_be_bytes([f[38], f[39], f[40], f[41]]);
        if self.gateway_only_arp {
            if tip != GW_IP && tip != DNS_IP {
                return;
            }
        } else if tip == sip || tip == self.guest_ip || (tip & MASK_IP) != NET_IP {
            return;
        }
        let mut gmac = [0u8; 6];
        gmac.copy_from_slice(&f[22..28]);
        self.inner.lock().unwrap().guest_mac = gmac;

        let mut r = vec![0u8; 42];
        r[0..6].copy_from_slice(&gmac);
        r[6..12].copy_from_slice(&GW_MAC);
        r[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
        r[14..16].copy_from_slice(&1u16.to_be_bytes());
        r[16..18].copy_from_slice(&ETH_IP.to_be_bytes());
        r[18] = 6;
        r[19] = 4;
        r[20..22].copy_from_slice(&2u16.to_be_bytes()); // ARP reply
        r[22..28].copy_from_slice(&GW_MAC);
        r[28..32].copy_from_slice(&tip.to_be_bytes());
        r[32..38].copy_from_slice(&gmac);
        r[38..42].copy_from_slice(&sip.to_be_bytes());
        self.emit(r);
    }

    fn handle_ipv4(self: &Arc<Self>, f: &[u8]) {
        if f.len() < 34 || (f[14] >> 4) != 4 {
            return;
        }
        let ihl = ((f[14] & 0x0f) as usize) * 4;
        if ihl < 20 || 14 + ihl > f.len() {
            return;
        }
        let total = u16::from_be_bytes([f[16], f[17]]) as usize;
        let frag = u16::from_be_bytes([f[20], f[21]]);
        if (frag & 0x3fff) != 0 {
            return;
        }
        let proto = f[23];
        let src = u32::from_be_bytes([f[26], f[27], f[28], f[29]]);
        let dst = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
        let l4 = 14 + ihl;
        let end = if total > 0 {
            f.len().min(14 + total)
        } else {
            f.len()
        };
        if end < l4 {
            return;
        }
        {
            let mut gmac = [0u8; 6];
            gmac.copy_from_slice(&f[6..12]);
            self.inner.lock().unwrap().guest_mac = gmac;
        }
        match proto {
            PROTO_TCP => self.handle_tcp(f, dst, l4, end),
            PROTO_UDP => self.handle_udp(f, src, dst, l4, end),
            PROTO_ICMP => self.handle_icmp(f, src, dst, l4, end),
            _ => {}
        }
    }

    fn build_ip_frame(
        &self,
        src: u32,
        dst: u32,
        proto: u8,
        l4_len: usize,
        dst_mac: Option<[u8; 6]>,
    ) -> Vec<u8> {
        let (gmac, ip_id) = {
            let mut inner = self.inner.lock().unwrap();
            inner.ip_id = inner.ip_id.wrapping_add(1);
            (inner.guest_mac, inner.ip_id)
        };
        let mut f = vec![0u8; 34 + l4_len];
        f[0..6].copy_from_slice(&dst_mac.unwrap_or(gmac));
        f[6..12].copy_from_slice(&GW_MAC);
        f[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&((20 + l4_len) as u16).to_be_bytes());
        f[18..20].copy_from_slice(&ip_id.to_be_bytes());
        f[20..22].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        f[22] = 64;
        f[23] = proto;
        f[26..30].copy_from_slice(&src.to_be_bytes());
        f[30..34].copy_from_slice(&dst.to_be_bytes());
        let csum = fold_checksum(sum16(&f[14..34], 0));
        f[24..26].copy_from_slice(&csum.to_be_bytes());
        f
    }

    fn send_udp(
        &self,
        src: u32,
        sport: u16,
        dst: u32,
        dport: u16,
        payload: &[u8],
        dst_mac: Option<[u8; 6]>,
    ) {
        let udp_len = 8 + payload.len();
        let mut f = self.build_ip_frame(src, dst, PROTO_UDP, udp_len, dst_mac);
        f[34..36].copy_from_slice(&sport.to_be_bytes());
        f[36..38].copy_from_slice(&dport.to_be_bytes());
        f[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());
        f[42..42 + payload.len()].copy_from_slice(payload);
        let mut csum = l4_checksum(&f[34..34 + udp_len], src, dst, PROTO_UDP);
        if csum == 0 {
            csum = 0xffff;
        }
        f[40..42].copy_from_slice(&csum.to_be_bytes());
        self.emit(f);
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_raw(
        &self,
        src_ip: u32,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        wnd: u16,
        opts: &[u8],
        payload: &[u8],
    ) {
        let hl = 20 + opts.len();
        let total = hl + payload.len();
        let mut f = self.build_ip_frame(src_ip, self.guest_ip, PROTO_TCP, total, None);
        f[34..36].copy_from_slice(&sport.to_be_bytes());
        f[36..38].copy_from_slice(&dport.to_be_bytes());
        f[38..42].copy_from_slice(&seq.to_be_bytes());
        f[42..46].copy_from_slice(&(if (flags & TCP_ACK) != 0 { ack } else { 0 }).to_be_bytes());
        f[46] = ((hl / 4) as u8) << 4;
        f[47] = flags;
        f[48..50].copy_from_slice(&wnd.to_be_bytes());
        if !opts.is_empty() {
            f[54..54 + opts.len()].copy_from_slice(opts);
        }
        if !payload.is_empty() {
            f[34 + hl..34 + hl + payload.len()].copy_from_slice(payload);
        }
        let csum = l4_checksum(&f[34..34 + total], src_ip, self.guest_ip, PROTO_TCP);
        f[50..52].copy_from_slice(&csum.to_be_bytes());
        self.emit(f);
    }

    fn handle_icmp(&self, f: &[u8], src: u32, dst: u32, l4: usize, end: usize) {
        if end - l4 < 8 || f[l4] != 8 || (dst != GW_IP && dst != DNS_IP) {
            return;
        }
        let len = end - l4;
        let mut r = self.build_ip_frame(dst, src, PROTO_ICMP, len, None);
        r[34..34 + len].copy_from_slice(&f[l4..end]);
        r[34] = 0; // Echo Reply
        r[36] = 0;
        r[37] = 0;
        let csum = fold_checksum(sum16(&r[34..34 + len], 0));
        r[36..38].copy_from_slice(&csum.to_be_bytes());
        self.emit(r);
    }

    fn send_icmp_unreachable(&self, f: &[u8], l4: usize, src: u32, dst: u32, code: u8) {
        let quote_end = f.len().min(l4 + 8);
        let quote = &f[14..quote_end];
        let len = 8 + quote.len();
        let mut r = self.build_ip_frame(dst, src, PROTO_ICMP, len, None);
        r[34] = 3;
        r[35] = code;
        r[42..42 + quote.len()].copy_from_slice(quote);
        let csum = fold_checksum(sum16(&r[34..34 + len], 0));
        r[36..38].copy_from_slice(&csum.to_be_bytes());
        self.emit(r);
    }

    fn handle_udp(self: &Arc<Self>, f: &[u8], src: u32, dst: u32, l4: usize, end: usize) {
        if end - l4 < 8 {
            return;
        }
        let sport = u16::from_be_bytes([f[l4], f[l4 + 1]]);
        let dport = u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]);
        let ulen = u16::from_be_bytes([f[l4 + 4], f[l4 + 5]]) as usize;
        let pend = end.min(l4 + ulen);
        if pend < l4 + 8 {
            return;
        }
        let payload = &f[l4 + 8..pend];
        if dport == 67 {
            self.handle_dhcp(payload);
            return;
        }
        if dport == 53 && (dst == DNS_IP || dst == GW_IP) {
            if payload.len() > 4096 {
                return;
            }
            let Some(permit) = self.dns_jobs.acquire(8) else {
                return;
            };
            let q = payload.to_vec();
            let stack = self.clone();
            std::thread::Builder::new()
                .name("unkernel-dns".into())
                .spawn(move || {
                    let _permit = permit;
                    stack.handle_dns_query(&q, src, sport, dst);
                })
                .ok();
            return;
        }
        if dst == u32::MAX || (dst >> 28) == 14 {
            return;
        }
        self.send_icmp_unreachable(f, l4, src, dst, 3);
    }

    fn handle_dhcp(&self, p: &[u8]) {
        if p.len() < 240 || p[0] != 1 {
            return;
        }
        if u32::from_be_bytes([p[236], p[237], p[238], p[239]]) != 0x6382_5363 {
            return;
        }
        let mut msg_type = 0u8;
        let mut i = 240usize;
        while i < p.len() && p[i] != 255 {
            if p[i] == 0 {
                i += 1;
                continue;
            }
            if i + 2 > p.len() {
                break;
            }
            let len = p[i + 1] as usize;
            if p[i] == 53 && len >= 1 && i + 2 < p.len() {
                msg_type = p[i + 2];
            }
            i += 2 + len;
        }
        let reply_type = match msg_type {
            1 => 2,     // DISCOVER -> OFFER
            3 | 8 => 5, // REQUEST / INFORM -> ACK
            _ => return,
        };

        let mut opts = Vec::with_capacity(64);
        opts.extend_from_slice(&[53, 1, reply_type, 54, 4]);
        opts.extend_from_slice(&GW_IP.to_be_bytes());
        if msg_type != 8 {
            opts.extend_from_slice(&[51, 4]);
            opts.extend_from_slice(&86400u32.to_be_bytes());
        }
        opts.extend_from_slice(&[1, 4]);
        opts.extend_from_slice(&MASK_IP.to_be_bytes());
        opts.extend_from_slice(&[3, 4]);
        opts.extend_from_slice(&GW_IP.to_be_bytes());
        opts.extend_from_slice(&[6, 4]);
        opts.extend_from_slice(&DNS_IP.to_be_bytes());
        opts.extend_from_slice(&[28, 4]);
        opts.extend_from_slice(&(NET_IP | !MASK_IP).to_be_bytes());
        opts.push(255);

        let mut r = vec![0u8; 240 + opts.len()];
        r[0] = 2; // BOOTREPLY
        r[1] = 1; // Ethernet
        r[2] = 6; // HLEN
        r[4..8].copy_from_slice(&p[4..8]);
        r[10..12].copy_from_slice(&p[10..12]);
        r[12..16].copy_from_slice(&p[12..16]);
        if msg_type != 8 {
            r[16..20].copy_from_slice(&self.guest_ip.to_be_bytes());
        }
        r[20..24].copy_from_slice(&GW_IP.to_be_bytes());
        r[28..44].copy_from_slice(&p[28..44]);
        r[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
        r[240..].copy_from_slice(&opts);

        if reply_type == 5 {
            let mut chaddr = [0u8; 6];
            chaddr.copy_from_slice(&p[28..34]);
            self.inner.lock().unwrap().guest_mac = chaddr;
        }
        self.send_udp(GW_IP, 67, u32::MAX, 68, &r, Some([0xff; 6]));
    }

    fn handle_dns_query(&self, q: &[u8], src: u32, sport: u16, dst: u32) {
        if q.len() < 12 || (q[2] & 0x80) != 0 {
            return;
        }
        if u16::from_be_bytes([q[4], q[5]]) != 1 {
            return;
        }
        let mut labels = Vec::new();
        let mut i = 12usize;
        while i < q.len() && q[i] != 0 {
            if (q[i] & 0xc0) != 0 {
                return;
            }
            let len = q[i] as usize;
            if i + 1 + len > q.len() {
                return;
            }
            if let Ok(s) = std::str::from_utf8(&q[i + 1..i + 1 + len]) {
                labels.push(s.to_string());
            } else {
                return;
            }
            i += 1 + len;
        }
        if i + 5 > q.len() {
            return;
        }
        let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
        let qclass = u16::from_be_bytes([q[i + 3], q[i + 4]]);
        let qend = i + 5;
        let name = labels.join(".").to_ascii_lowercase();
        if name.len() > 253 {
            return;
        }
        let mut ttl = 60;

        let (rcode, addrs, decision): (u16, Vec<Ipv4Addr>, &'static str) = if self.cfg.sinkhole {
            if qtype == 1 && qclass == 1 {
                // Deterministic RFC 2544 benchmark IP (198.18.x.y) — zero host DNS queries!
                let mut h: u32 = 2166136261;
                for b in name.to_ascii_lowercase().bytes() {
                    h ^= b as u32;
                    h = h.wrapping_mul(16777619);
                }
                let oct2 = ((h >> 8) & 0xff) as u8;
                let oct3 = ((h & 0xff) as u8).clamp(1, 254);
                let syn_ip = Ipv4Addr::new(198, 18, oct2, oct3);
                self.remember_dns(u32::from(syn_ip), &name, ttl);
                (0, vec![syn_ip], "sinkhole")
            } else {
                (0, Vec::new(), "no_ipv6")
            }
        } else if self.cfg.deny_all_egress || !self.is_domain_allowed(&name) {
            (5, Vec::new(), "deny_allowlist") // REFUSED with zero host UDP egress
        } else if qtype == 1 && qclass == 1 {
            let dns_denied = if let Some(mon) = &self.monitor
                && mon.ask_net()
                && self.cfg.allow_hosts.is_empty()
            {
                let target = format!("dns:{name}");
                let dec = mon.request_approval(
                    ApprovalKind::NetConnect,
                    &target,
                    target.clone(),
                    Some(format!("dns query qtype={qtype}")),
                );
                !dec.is_allowed()
            } else {
                false
            };
            if dns_denied {
                (5, Vec::new(), "deny_user")
            } else {
                match resolve_a_records(&name, &self.resolvers) {
                    Ok((raw_ips, lifetime)) => {
                        ttl = lifetime.max(MIN_DNS_CACHE_TTL_SECS);
                        let had_any = !raw_ips.is_empty();
                        let filtered: Vec<Ipv4Addr> = raw_ips
                            .into_iter()
                            .filter(|ip| self.cfg.allow_lan || !is_non_public_ipv4(*ip))
                            .collect();
                        if filtered.is_empty() {
                            (3, Vec::new(), if had_any { "deny_lan" } else { "nxdomain" })
                        } else {
                            for ip in &filtered {
                                self.remember_dns(u32::from(*ip), &name, ttl);
                            }
                            (0, filtered, "allow")
                        }
                    }
                    Err(_) => (2, Vec::new(), "servfail"),
                }
            }
        } else {
            // Return NOERROR with 0 answers for AAAA / other types so IPv4 fallback is immediate
            (0, Vec::new(), "no_ipv6")
        };

        if let Some(mon) = &self.monitor
            && (qtype == 1 || rcode == 5)
        {
            mon.emit(AuditEvent::NetDns {
                ts_ms: now_unix_ms(),
                domain: name,
                qtype,
                resolved_ips: addrs.iter().map(|ip| ip.to_string()).collect(),
                decision: decision.to_string(),
                proc: mon.net_proc(),
            });
        }

        let mut r = Vec::with_capacity(qend + addrs.len() * 16);
        r.extend_from_slice(&q[..qend]);
        let flags: u16 = ((q[2] as u16 & 1) << 8) | 0x8080 | rcode;
        r[2..4].copy_from_slice(&flags.to_be_bytes());
        r[6..8].copy_from_slice(&(addrs.len() as u16).to_be_bytes());
        r[8..10].copy_from_slice(&0u16.to_be_bytes());
        r[10..12].copy_from_slice(&0u16.to_be_bytes());
        for ip in addrs {
            r.extend_from_slice(&0xc00cu16.to_be_bytes()); // pointer to question name
            r.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            r.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            r.extend_from_slice(&ttl.to_be_bytes()); // TTL
            r.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            r.extend_from_slice(&ip.octets());
        }
        self.send_udp(dst, 53, src, sport, &r, None);
    }

    fn handle_tcp(self: &Arc<Self>, f: &[u8], dst_ip: u32, l4: usize, end: usize) {
        if end - l4 < 20 {
            return;
        }
        let hl = ((f[l4 + 12] >> 4) as usize) * 4;
        if hl < 20 || l4 + hl > end {
            return;
        }
        let sport = u16::from_be_bytes([f[l4], f[l4 + 1]]);
        let dport = u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]);
        let seq = u32::from_be_bytes([f[l4 + 4], f[l4 + 5], f[l4 + 6], f[l4 + 7]]);
        let ack = u32::from_be_bytes([f[l4 + 8], f[l4 + 9], f[l4 + 10], f[l4 + 11]]);
        let flags = f[l4 + 13];
        let win = u16::from_be_bytes([f[l4 + 14], f[l4 + 15]]);
        let payload = &f[l4 + hl..end];

        let key = TcpKey {
            gport: sport,
            dst_ip,
            dst_port: dport,
        };

        let existing = { self.inner.lock().unwrap().tcp.get(&key).cloned() };

        if (flags & (TCP_SYN | TCP_ACK)) == TCP_SYN {
            if let Some(c) = existing {
                let same_irs = c.lock().unwrap().irs == seq;
                if same_irs {
                    self.tcp_segment(&c, seq, ack, flags, win, payload);
                    return;
                }
                self.close_conn(&c);
            }

            let mut mss = 536usize;
            let mut wscale: Option<u8> = None;
            let mut i = l4 + 20;
            while i < l4 + hl {
                let kind = f[i];
                if kind == 0 {
                    break;
                }
                if kind == 1 {
                    i += 1;
                    continue;
                }
                if i + 2 > l4 + hl {
                    break;
                }
                let olen = (f[i + 1] as usize).max(2);
                if i + olen > l4 + hl {
                    break;
                }
                if kind == 2 && olen >= 4 {
                    mss = (u16::from_be_bytes([f[i + 2], f[i + 3]]) as usize).clamp(536, 1460);
                } else if kind == 3 && olen >= 3 {
                    wscale = Some(f[i + 2].min(14));
                }
                i += olen;
            }

            let domain = self
                .inner
                .lock()
                .unwrap()
                .dns_names
                .iter()
                .rev()
                .find(|(ip, _, expires)| *ip == dst_ip && *expires > Instant::now())
                .map(|(_, n, _)| n.clone());

            // Enforce SSRF / LAN block and static domain allowlist BEFORE opening any host socket!
            if !self.is_ip_allowed(dst_ip) {
                if let Some(mon) = &self.monitor {
                    let ip_addr = Ipv4Addr::from(dst_ip);
                    let decision = if !self.cfg.allow_lan && is_non_public_ipv4(ip_addr)
                        || dst_ip == GW_IP
                        || (dst_ip & MASK_IP) == NET_IP
                    {
                        "deny_lan"
                    } else {
                        "deny_allowlist"
                    };
                    mon.emit(AuditEvent::NetConnect {
                        ts_ms: now_unix_ms(),
                        ip: ip_addr.to_string(),
                        domain,
                        port: dport,
                        decision: decision.to_string(),
                        proc: mon.net_proc(),
                    });
                }
                self.send_tcp_raw(
                    dst_ip,
                    dport,
                    sport,
                    0,
                    seq.wrapping_add(1),
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
                return;
            }

            let mut iss_bytes = [0u8; 4];
            crate::sandbox::fill_random(&mut iss_bytes);
            let iss = u32::from_le_bytes(iss_bytes);
            let rcv_wscale = if wscale.is_some() { 4 } else { 0 };
            let snd_wscale = wscale.unwrap_or(0);
            let init_proc = self.monitor.as_ref().and_then(|m| m.net_proc());

            let Some(permit) = self.connections.acquire(64) else {
                self.send_tcp_raw(
                    dst_ip,
                    dport,
                    sport,
                    0,
                    seq.wrapping_add(1),
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
                return;
            };
            let now = Instant::now();
            let sinkhole_session = if self.cfg.sinkhole {
                Some(SinkholeSession::new(
                    domain.clone(),
                    Ipv4Addr::from(dst_ip),
                    init_proc.clone(),
                    self.mitm_ca.clone(),
                ))
            } else {
                None
            };
            let conn = Arc::new(Mutex::new(TcpConn {
                _permit: permit,
                key,
                is_inbound: false,
                domain: domain.clone(),
                sni: None,
                proc: init_proc.clone(),
                opened_at: now,
                last_activity: now,
                bytes_tx: 0,
                bytes_rx: 0,
                inspected_first_tx: false,
                preface: Preface::default(),
                mitm_http: MitmHttpGate::default(),
                mitm_host_approved: false,
                sinkhole: sinkhole_session,
                tx_lock: Arc::default(),
                connected_ok: false,
                vmi_tls: None,
                mitm: None,
                irs: seq,
                rcv_nxt: seq.wrapping_add(1),
                iss,
                snd_una: iss,
                snd_nxt: iss,
                mss,
                snd_wscale,
                rcv_wscale,
                snd_wl: iss.wrapping_add(1).wrapping_add(win as u32),
                sendq: VecDeque::new(),
                state: TcpState::Connecting,
                remote_eof: false,
                fin_sent: false,
                guest_fin: false,
                rto: RTO_INITIAL,
                retries: 0,
                deadline: None,
                stream: None,
            }));

            {
                let mut inner = self.inner.lock().unwrap();
                if inner.closed || inner.tcp.contains_key(&key) {
                    return;
                }
                inner.tcp.insert(key, conn.clone());
            }

            if self.cfg.sinkhole {
                if let Some(mon) = &self.monitor {
                    mon.emit(AuditEvent::NetConnect {
                        ts_ms: now_unix_ms(),
                        ip: Ipv4Addr::from(dst_ip).to_string(),
                        domain,
                        port: dport,
                        decision: "sinkhole".to_string(),
                        proc: init_proc,
                    });
                }
                let mut c = conn.lock().unwrap();
                c.connected_ok = true;
                c.state = TcpState::SynRcvd;
                self.send_syn_ack_locked(&mut c);
                return;
            }

            if self.defer_for_preface(dport) {
                let mut c = conn.lock().unwrap();
                c.state = TcpState::SynRcvd;
                self.send_syn_ack_locked(&mut c);
                return;
            }
            let stack = self.clone();
            let worker = conn.clone();
            if std::thread::Builder::new()
                .name(format!("net-tcp-{sport}"))
                .spawn(move || stack.drive_tcp_connect(worker))
                .is_err()
            {
                self.close_conn(&conn);
            }
            return;
        }

        if let Some(c) = existing {
            self.tcp_segment(&c, seq, ack, flags, win, payload);
            return;
        }

        if (flags & TCP_RST) != 0 {
            return;
        }
        if (flags & TCP_ACK) != 0 {
            self.send_tcp_raw(dst_ip, dport, sport, ack, 0, TCP_RST, 0, &[], &[]);
        } else {
            let rcv =
                seq.wrapping_add(payload.len() as u32 + if (flags & TCP_FIN) != 0 { 1 } else { 0 });
            self.send_tcp_raw(dst_ip, dport, sport, 0, rcv, TCP_RST | TCP_ACK, 0, &[], &[]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_decrypted_tls(
        &self,
        ip: u32,
        domain: Option<String>,
        port: u16,
        method: &str,
        direction: &str,
        plain: &[u8],
        proc_info: Option<ProcInfo>,
    ) {
        let Some(mon) = &self.monitor else { return };
        if plain.is_empty() {
            return;
        }
        let ip_s = Ipv4Addr::from(ip).to_string();
        let (http_summary, preview) = summarize_tls_plaintext(plain);
        if direction == "tx"
            && let Some((http_method, path, host)) = extract_http_request(plain)
        {
            mon.emit(AuditEvent::NetHttp {
                ts_ms: now_unix_ms(),
                ip: ip_s.clone(),
                port,
                method: http_method,
                path,
                host,
                proc: proc_info.clone(),
            });
        }
        mon.emit(AuditEvent::NetTlsDecrypted {
            ts_ms: now_unix_ms(),
            ip: ip_s,
            domain,
            port,
            method: method.to_string(),
            direction: direction.to_string(),
            http_summary,
            preview,
            bytes: plain.len(),
            proc: proc_info,
        });
    }

    fn apply_sinkhole_step(
        &self,
        conn: &Arc<Mutex<TcpConn>>,
        key: TcpKey,
        proc_info: Option<ProcInfo>,
        step: SinkholeStep,
    ) {
        if let Some(sni) = step.sni_event
            && let Some(mon) = &self.monitor
        {
            mon.emit(AuditEvent::NetTlsSni {
                ts_ms: now_unix_ms(),
                ip: Ipv4Addr::from(key.dst_ip).to_string(),
                port: key.dst_port,
                sni,
                proc: proc_info.clone(),
            });
        }
        if let Some((eff_domain, plain)) = step.captured {
            self.emit_decrypted_tls(
                key.dst_ip,
                eff_domain,
                key.dst_port,
                "sinkhole",
                "tx",
                &plain,
                proc_info,
            );
        }
        if !step.to_guest.is_empty() || step.close_after {
            let mut c = conn.lock().unwrap();
            if c.state == TcpState::Closed {
                return;
            }
            if !step.to_guest.is_empty() {
                c.bytes_rx += step.to_guest.len() as u64;
                if !c.enqueue(&step.to_guest) {
                    drop(c);
                    self.reject_conn(conn);
                    return;
                }
            }
            if step.close_after {
                c.remote_eof = true;
            }
            self.flush_locked(&mut c);
        }
    }

    fn drive_tcp_connect(self: &Arc<Self>, conn: Arc<Mutex<TcpConn>>) {
        let (key, domain, proc_info) = {
            let c = conn.lock().unwrap();
            (c.key, c.domain.clone(), c.proc.clone())
        };

        let Some(stream) = self.dial_upstream(&conn, key, domain, proc_info) else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(reader) = stream.try_clone() else {
            self.close_conn(&conn);
            return;
        };

        {
            let mut c = conn.lock().unwrap();
            if c.state != TcpState::Connecting {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            c.connected_ok = true;
            c.stream = Some(stream);
            c.state = TcpState::SynRcvd;
            self.send_syn_ack_locked(&mut c);
        }

        self.drive_upstream_rx(conn, reader);
    }

    fn name_at_ip(&self, ip: u32, name: &str) -> bool {
        self.is_domain_allowed(name)
            && self
                .inner
                .lock()
                .unwrap()
                .dns_names
                .iter()
                .any(|(addr, n, expires)| {
                    *addr == ip
                        && *expires > Instant::now()
                        && n.eq_ignore_ascii_case(name.trim_end_matches('.'))
                })
    }

    fn dial_upstream(
        &self,
        conn: &Arc<Mutex<TcpConn>>,
        key: TcpKey,
        domain: Option<String>,
        proc_info: Option<ProcInfo>,
    ) -> Option<TcpStream> {
        let ip_addr = Ipv4Addr::from(key.dst_ip);
        // Interactive approval gate (holds TCP SYN before any host socket is opened!)
        let connect_decision = if let Some(mon) = &self.monitor
            && mon.ask_net()
        {
            let (remember_key, target) =
                format_net_target(domain.as_deref(), ip_addr, key.dst_port);
            let decision = mon.request_approval(
                ApprovalKind::NetConnect,
                &remember_key,
                target,
                Some(format!("ip={ip_addr} port={}", key.dst_port)),
            );
            if !decision.is_allowed() {
                mon.emit(AuditEvent::NetConnect {
                    ts_ms: now_unix_ms(),
                    ip: ip_addr.to_string(),
                    domain: domain.clone(),
                    port: key.dst_port,
                    decision: "deny_user".to_string(),
                    proc: proc_info,
                });
                let rcv_nxt = conn.lock().unwrap().rcv_nxt;
                self.send_tcp_raw(
                    key.dst_ip,
                    key.dst_port,
                    key.gport,
                    0,
                    rcv_nxt,
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
                self.close_conn(conn);
                return None;
            }
            match decision {
                crate::monitor::ApprovalDecision::AllowAlways => "allow_always",
                _ => "allow_once",
            }
        } else {
            "allow"
        };

        if let Some(mon) = &self.monitor {
            mon.emit(AuditEvent::NetConnect {
                ts_ms: now_unix_ms(),
                ip: ip_addr.to_string(),
                domain: domain.clone(),
                port: key.dst_port,
                decision: connect_decision.to_string(),
                proc: proc_info,
            });
        }

        if !self.cfg.allow_hosts.is_empty()
            && !domain
                .as_deref()
                .is_some_and(|name| self.name_at_ip(key.dst_ip, name))
        {
            self.reject_conn(conn);
            return None;
        }
        if conn.lock().unwrap().state == TcpState::Closed {
            return None;
        }
        let dial_ip = if key.dst_ip == GW_IP {
            Ipv4Addr::LOCALHOST
        } else {
            ip_addr
        };
        let addr = SocketAddrV4::new(dial_ip, key.dst_port);
        let stream = match TcpStream::connect_timeout(&addr.into(), Duration::from_secs(15)) {
            Ok(s) => s,
            Err(_) => {
                let rcv_nxt = conn.lock().unwrap().rcv_nxt;
                self.send_tcp_raw(
                    key.dst_ip,
                    key.dst_port,
                    key.gport,
                    0,
                    rcv_nxt,
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
                self.close_conn(conn);
                return None;
            }
        };
        Some(stream)
    }

    fn drive_upstream_rx(&self, conn: Arc<Mutex<TcpConn>>, mut reader: TcpStream) {
        let key = conn.lock().unwrap().key;
        let mut buf = [0u8; 16384];
        loop {
            // Simple backpressure if sendq is very full
            loop {
                let (closed, full) = {
                    let c = conn.lock().unwrap();
                    (c.state == TcpState::Closed, c.sendq.len() >= SNDBUF_HIGH)
                };
                if closed {
                    return;
                }
                if !full {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }

            match reader.read(&mut buf) {
                Ok(0) => {
                    let mitm = { conn.lock().unwrap().mitm.clone() };
                    let close_bytes = mitm
                        .map(|m| m.lock().unwrap().on_upstream_eof())
                        .unwrap_or_default();
                    let mut c = conn.lock().unwrap();
                    if c.state == TcpState::Closed {
                        return;
                    }
                    if !close_bytes.is_empty() {
                        c.bytes_rx += close_bytes.len() as u64;
                        if !c.enqueue(&close_bytes) {
                            drop(c);
                            self.reject_conn(&conn);
                            return;
                        }
                    }
                    c.remote_eof = true;
                    self.flush_locked(&mut c);
                    return;
                }
                Ok(n) => {
                    let (mitm, vmi_tls, eff_domain, proc_info) = {
                        let c = conn.lock().unwrap();
                        if c.state == TcpState::Closed {
                            return;
                        }
                        (
                            c.mitm.clone(),
                            c.vmi_tls.clone(),
                            c.sni.clone().or_else(|| c.domain.clone()),
                            c.proc.clone(),
                        )
                    };
                    if let Some(m) = mitm {
                        let step = match m.lock().unwrap().on_upstream_rx(&buf[..n]) {
                            Ok(s) => s,
                            Err(_) => {
                                self.close_conn(&conn);
                                return;
                            }
                        };
                        if !step.to_upstream.is_empty()
                            && reader.write_all(&step.to_upstream).is_err()
                        {
                            self.close_conn(&conn);
                            return;
                        }
                        if !step.decrypted.is_empty() {
                            self.emit_decrypted_tls(
                                key.dst_ip,
                                eff_domain,
                                key.dst_port,
                                "mitm",
                                "rx",
                                &step.decrypted,
                                proc_info,
                            );
                        }
                        if !step.to_guest.is_empty() {
                            let mut c = conn.lock().unwrap();
                            if c.state == TcpState::Closed {
                                return;
                            }
                            c.bytes_rx += step.to_guest.len() as u64;
                            if !c.enqueue(&step.to_guest) {
                                drop(c);
                                self.reject_conn(&conn);
                                return;
                            }
                            self.flush_locked(&mut c);
                        }
                    } else {
                        if let Some(v) = vmi_tls {
                            let plains = v.lock().unwrap().observe_rx(&buf[..n]);
                            for pt in plains {
                                self.emit_decrypted_tls(
                                    key.dst_ip,
                                    eff_domain.clone(),
                                    key.dst_port,
                                    "vmi",
                                    "rx",
                                    &pt,
                                    proc_info.clone(),
                                );
                            }
                        }
                        let mut c = conn.lock().unwrap();
                        if c.state == TcpState::Closed {
                            return;
                        }
                        c.bytes_rx += n as u64;
                        if !c.enqueue(&buf[..n]) {
                            drop(c);
                            self.reject_conn(&conn);
                            return;
                        }
                        self.flush_locked(&mut c);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let c = conn.lock().unwrap();
                    if c.state == TcpState::Closed {
                        return;
                    }
                    let (snd_nxt, rcv_nxt) = (c.snd_nxt, c.rcv_nxt);
                    drop(c);
                    self.send_tcp_raw(
                        key.dst_ip,
                        key.dst_port,
                        key.gport,
                        snd_nxt,
                        rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        &[],
                        &[],
                    );
                    self.close_conn(&conn);
                    return;
                }
            }
        }
    }

    fn open_inbound_tcp(self: &Arc<Self>, guest_port: u16, stream: TcpStream) {
        let Some(permit) = self.inbound_connections.acquire(INBOUND_FORWARD_LIMIT) else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let mut src_port = self.next_fwd_port.fetch_add(1, Ordering::Relaxed);
        if !(40000..60000).contains(&src_port) {
            self.next_fwd_port.store(40001, Ordering::Relaxed);
            src_port = 40000;
        }
        let key = TcpKey {
            gport: guest_port,
            dst_ip: GW_IP,
            dst_port: src_port,
        };
        let mut iss_bytes = [0u8; 4];
        crate::sandbox::fill_random(&mut iss_bytes);
        let iss = u32::from_le_bytes(iss_bytes);
        let now = Instant::now();

        let conn = Arc::new(Mutex::new(TcpConn {
            _permit: permit,
            key,
            is_inbound: true,
            domain: Some(format!("hostfwd:{guest_port}")),
            sni: None,
            proc: None,
            opened_at: now,
            last_activity: now,
            bytes_tx: 0,
            bytes_rx: 0,
            inspected_first_tx: true,
            preface: Preface::default(),
            mitm_http: MitmHttpGate::default(),
            mitm_host_approved: false,
            sinkhole: None,
            tx_lock: Arc::default(),
            connected_ok: false,
            vmi_tls: None,
            mitm: None,
            irs: 0,
            rcv_nxt: 0,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            mss: 1460,
            snd_wscale: 0,
            rcv_wscale: 0,
            snd_wl: iss.wrapping_add(1).wrapping_add(65535),
            sendq: VecDeque::new(),
            state: TcpState::SynSent,
            remote_eof: false,
            fin_sent: false,
            guest_fin: false,
            rto: RTO_INITIAL,
            retries: 0,
            deadline: None,
            stream: Some(stream),
        }));

        {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed || inner.tcp.contains_key(&key) {
                return;
            }
            inner.tcp.insert(key, conn.clone());
        }
        let mut c = conn.lock().unwrap();
        self.send_syn_locked(&mut c);
    }

    fn send_syn_locked(&self, c: &mut TcpConn) {
        let opts = [2u8, 4, 0x05, 0xb4]; // MSS = 1460
        let wnd = c.rcv_wnd();
        self.send_tcp_raw(
            c.key.dst_ip,
            c.key.dst_port,
            c.key.gport,
            c.iss,
            0,
            TCP_SYN,
            wnd,
            &opts,
            &[],
        );
        c.snd_nxt = c.iss.wrapping_add(1);
        c.deadline = Some(Instant::now() + c.rto);
    }

    fn drive_tcp_inbound_rx(self: Arc<Self>, conn: Arc<Mutex<TcpConn>>, mut reader: TcpStream) {
        let key = conn.lock().unwrap().key;
        let mut buf = [0u8; 16_384];
        loop {
            if self.stop.load(Ordering::Relaxed) {
                self.close_conn(&conn);
                return;
            }
            {
                let c = conn.lock().unwrap();
                if c.state == TcpState::Closed {
                    return;
                }
                if c.sendq.len() > SNDBUF_HIGH {
                    drop(c);
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
            }
            match reader.read(&mut buf) {
                Ok(0) => {
                    let mut c = conn.lock().unwrap();
                    if c.state == TcpState::Closed {
                        return;
                    }
                    c.remote_eof = true;
                    self.flush_locked(&mut c);
                    return;
                }
                Ok(n) => {
                    let mut c = conn.lock().unwrap();
                    if c.state == TcpState::Closed {
                        return;
                    }
                    c.last_activity = Instant::now();
                    c.bytes_rx += n as u64;
                    if !c.enqueue(&buf[..n]) {
                        drop(c);
                        self.reject_conn(&conn);
                        return;
                    }
                    self.flush_locked(&mut c);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    let expired = {
                        let c = conn.lock().unwrap();
                        if c.state == TcpState::Closed {
                            return;
                        }
                        c.last_activity.elapsed() >= INBOUND_FORWARD_IDLE_TIMEOUT
                    };
                    if expired {
                        self.reject_conn(&conn);
                        return;
                    }
                    continue;
                }
                Err(_) => {
                    let c = conn.lock().unwrap();
                    if c.state == TcpState::Closed {
                        return;
                    }
                    let (snd_nxt, rcv_nxt) = (c.snd_nxt, c.rcv_nxt);
                    drop(c);
                    self.send_tcp_raw(
                        key.dst_ip,
                        key.dst_port,
                        key.gport,
                        snd_nxt,
                        rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        &[],
                        &[],
                    );
                    self.close_conn(&conn);
                    return;
                }
            }
        }
    }

    fn send_syn_ack_locked(&self, c: &mut TcpConn) {
        let mut opts = vec![2, 4, 0x05, 0xb4]; // MSS = 1460
        if c.snd_wscale > 0 || c.rcv_wscale > 0 {
            opts.extend_from_slice(&[1, 3, 3, c.rcv_wscale]);
        }
        let wnd = c.rcv_wnd();
        self.send_tcp_raw(
            c.key.dst_ip,
            c.key.dst_port,
            c.key.gport,
            c.iss,
            c.rcv_nxt,
            TCP_SYN | TCP_ACK,
            wnd,
            &opts,
            &[],
        );
        c.snd_nxt = c.iss.wrapping_add(1);
        c.deadline = Some(Instant::now() + c.rto);
    }

    fn flush_locked(&self, c: &mut TcpConn) {
        if c.state != TcpState::Established {
            return;
        }
        let mut sent = false;
        loop {
            let off = seq_diff(c.snd_nxt, c.snd_una);
            if off < 0 {
                break;
            }
            let off_u = off as usize;
            let unsent = c.sendq.len().saturating_sub(off_u);
            let room = seq_diff(c.snd_wl, c.snd_nxt);
            if unsent == 0 || room <= 0 {
                break;
            }
            let n = unsent.min(room as usize).min(c.mss);
            let mut seg = Vec::with_capacity(n);
            for i in 0..n {
                seg.push(c.sendq[off_u + i]);
            }
            let wnd = c.rcv_wnd();
            self.send_tcp_raw(
                c.key.dst_ip,
                c.key.dst_port,
                c.key.gport,
                c.snd_nxt,
                c.rcv_nxt,
                TCP_PSH | TCP_ACK,
                wnd,
                &[],
                &seg,
            );
            c.snd_nxt = c.snd_nxt.wrapping_add(n as u32);
            sent = true;
        }
        if c.remote_eof && !c.fin_sent && seq_diff(c.snd_nxt, c.snd_una) as usize == c.sendq.len() {
            let wnd = c.rcv_wnd();
            self.send_tcp_raw(
                c.key.dst_ip,
                c.key.dst_port,
                c.key.gport,
                c.snd_nxt,
                c.rcv_nxt,
                TCP_FIN | TCP_ACK,
                wnd,
                &[],
                &[],
            );
            c.snd_nxt = c.snd_nxt.wrapping_add(1);
            c.fin_sent = true;
            sent = true;
        }
        if (sent || (!c.sendq.is_empty() && seq_diff(c.snd_wl, c.snd_nxt) <= 0))
            && c.deadline.is_none()
        {
            c.deadline = Some(Instant::now() + c.rto);
        }
    }

    fn tcp_segment(
        self: &Arc<Self>,
        conn: &Arc<Mutex<TcpConn>>,
        seq: u32,
        ack: u32,
        flags: u8,
        win: u16,
        payload: &[u8],
    ) {
        let tx_lock = conn.lock().unwrap().tx_lock.clone();
        let _tx = tx_lock.lock().unwrap();
        let mut to_write: Option<(Vec<u8>, bool)> = None;
        let mut start_inbound_rx: Option<TcpStream> = None;
        let mut should_close = false;

        {
            let mut c = conn.lock().unwrap();
            if c.state == TcpState::Closed {
                return;
            }
            if (flags & TCP_RST) != 0 {
                should_close = true;
            } else if c.state == TcpState::SynSent {
                if (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && ack == c.snd_nxt {
                    c.irs = seq;
                    c.rcv_nxt = seq.wrapping_add(1);
                    c.snd_una = ack;
                    c.snd_wl = ack.wrapping_add(win as u32);
                    c.state = TcpState::Established;
                    c.connected_ok = true;
                    c.retries = 0;
                    c.rto = RTO_INITIAL;
                    c.deadline = None;
                    let wnd = c.rcv_wnd();
                    self.send_tcp_raw(
                        c.key.dst_ip,
                        c.key.dst_port,
                        c.key.gport,
                        c.snd_nxt,
                        c.rcv_nxt,
                        TCP_ACK,
                        wnd,
                        &[],
                        &[],
                    );
                    start_inbound_rx = c.stream.as_ref().and_then(|s| s.try_clone().ok());
                }
            } else if (flags & TCP_SYN) != 0 {
                if c.state == TcpState::SynRcvd {
                    c.snd_nxt = c.iss;
                    self.send_syn_ack_locked(&mut c);
                }
            } else if (flags & TCP_ACK) != 0 && c.state != TcpState::Connecting {
                if seq_lt(c.snd_una, ack) && seq_le(ack, c.snd_nxt) {
                    let mut n = seq_diff(ack, c.snd_una);
                    if c.state == TcpState::SynRcvd {
                        c.state = TcpState::Established;
                        n -= 1;
                    }
                    if c.fin_sent && ack == c.snd_nxt {
                        n -= 1;
                    }
                    if n > 0 {
                        let drop_n = (n as usize).min(c.sendq.len());
                        c.sendq.drain(..drop_n);
                    }
                    c.snd_una = ack;
                    c.retries = 0;
                    c.rto = RTO_INITIAL;
                    c.deadline = if c.snd_una != c.snd_nxt {
                        Some(Instant::now() + c.rto)
                    } else {
                        None
                    };
                }

                if c.state == TcpState::Established {
                    if seq_le(c.snd_una, ack) {
                        c.snd_wl = ack.wrapping_add((win as u32) << c.snd_wscale);
                    }
                    if c.snd_una == c.snd_nxt {
                        c.retries = 0;
                    }

                    let mut need_ack = false;
                    let has_fin = (flags & TCP_FIN) != 0;
                    if !payload.is_empty() || has_fin {
                        let skip = seq_diff(c.rcv_nxt, seq);
                        if skip > 0 {
                            let total_seg = payload.len() as i32 + if has_fin { 1 } else { 0 };
                            if skip >= total_seg {
                                let wnd = c.rcv_wnd();
                                self.send_tcp_raw(
                                    c.key.dst_ip,
                                    c.key.dst_port,
                                    c.key.gport,
                                    c.snd_nxt,
                                    c.rcv_nxt,
                                    TCP_ACK,
                                    wnd,
                                    &[],
                                    &[],
                                );
                                return;
                            }
                            let start = (skip as usize).min(payload.len());
                            let slice = &payload[start..];
                            if !slice.is_empty() && !c.guest_fin {
                                c.rcv_nxt = c.rcv_nxt.wrapping_add(slice.len() as u32);
                                to_write = Some((slice.to_vec(), false));
                            }
                            if has_fin && !c.guest_fin {
                                c.guest_fin = true;
                                c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
                                if let Some((_, ref mut fin)) = to_write {
                                    *fin = true;
                                } else {
                                    to_write = Some((Vec::new(), true));
                                }
                            }
                            need_ack = true;
                        } else if skip < 0 {
                            let wnd = c.rcv_wnd();
                            self.send_tcp_raw(
                                c.key.dst_ip,
                                c.key.dst_port,
                                c.key.gport,
                                c.snd_nxt,
                                c.rcv_nxt,
                                TCP_ACK,
                                wnd,
                                &[],
                                &[],
                            );
                            return;
                        } else {
                            if !payload.is_empty() && !c.guest_fin {
                                c.rcv_nxt = c.rcv_nxt.wrapping_add(payload.len() as u32);
                                to_write = Some((payload.to_vec(), false));
                            }
                            if has_fin && !c.guest_fin {
                                c.guest_fin = true;
                                c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
                                if let Some((_, ref mut fin)) = to_write {
                                    *fin = true;
                                } else {
                                    to_write = Some((Vec::new(), true));
                                }
                            }
                            need_ack = true;
                        }
                    }

                    let before = c.snd_nxt;
                    self.flush_locked(&mut c);
                    if need_ack && c.snd_nxt == before {
                        let wnd = c.rcv_wnd();
                        self.send_tcp_raw(
                            c.key.dst_ip,
                            c.key.dst_port,
                            c.key.gport,
                            c.snd_nxt,
                            c.rcv_nxt,
                            TCP_ACK,
                            wnd,
                            &[],
                            &[],
                        );
                    }
                    if c.guest_fin && c.fin_sent && c.snd_una == c.snd_nxt {
                        should_close = true;
                    }
                }
            }
        }

        if let Some(reader) = start_inbound_rx {
            let stack = self.clone();
            let c_rx = conn.clone();
            if std::thread::Builder::new()
                .name("net-fwd-rx".into())
                .spawn(move || stack.drive_tcp_inbound_rx(c_rx, reader))
                .is_err()
            {
                self.close_conn(conn);
                return;
            }
        }

        if let Some((data, fin)) = to_write {
            // Handle socket-free in-memory sinkhole traffic directly over guest TCP buffers.
            let sinkhole_step = {
                let mut c = conn.lock().unwrap();
                if c.state == TcpState::Closed {
                    return;
                }
                c.last_activity = Instant::now();
                let key = c.key;
                if let Some(sink) = c.sinkhole.as_mut() {
                    let proc_info = sink.proc_info.clone();
                    let step = sink.on_guest_data(&data, fin);
                    c.bytes_tx += data.len() as u64;
                    Some((key, proc_info, step))
                } else {
                    None
                }
            };
            if let Some((key, proc_info, step)) = sinkhole_step {
                self.apply_sinkhole_step(conn, key, proc_info, step);
                if should_close {
                    self.close_conn(conn);
                }
                return;
            }

            let data = {
                let mut c = conn.lock().unwrap();
                let parse_http = self.defer_for_preface(c.key.dst_port);
                let require_allowed = !self.cfg.allow_hosts.is_empty() && !self.cfg.sinkhole;
                if c.is_inbound || (!parse_http && self.mitm_ca.is_none() && self.vmi_tls.is_none())
                {
                    data
                } else {
                    let key = c.key;
                    let result =
                        c.preface
                            .filter(data, parse_http, require_allowed, key.dst_port, |name| {
                                !require_allowed || self.name_at_ip(key.dst_ip, name)
                            });
                    match result {
                        Ok(data) if !(fin && c.preface.pending()) => data,
                        _ => {
                            drop(c);
                            self.reject_conn(conn);
                            return;
                        }
                    }
                }
            };
            if data.is_empty() && !fin {
                return;
            }
            let (existing, key, domain, preface_complete, proc_info) = {
                let c = conn.lock().unwrap();
                if c.state == TcpState::Closed {
                    return;
                }
                (
                    c.stream.as_ref().and_then(|s| s.try_clone().ok()),
                    c.key,
                    c.preface
                        .sni
                        .clone()
                        .or_else(|| c.preface.http_host.clone()),
                    c.preface.complete,
                    c.proc.clone(),
                )
            };
            let mut s = match existing {
                Some(stream) => stream,
                None if preface_complete
                    && !data.is_empty()
                    && self.defer_for_preface(key.dst_port)
                    && (self.cfg.allow_hosts.is_empty() || domain.is_some()) =>
                {
                    let Some(stream) = self.dial_upstream(conn, key, domain.clone(), proc_info)
                    else {
                        return;
                    };
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let _ = stream.set_nodelay(true);
                    let (Ok(reader), Ok(writer)) = (stream.try_clone(), stream.try_clone()) else {
                        self.reject_conn(conn);
                        return;
                    };
                    {
                        let mut c = conn.lock().unwrap();
                        if c.state == TcpState::Closed {
                            return;
                        }
                        c.stream = Some(stream);
                        c.domain = domain;
                        c.connected_ok = true;
                    }
                    let (stack, worker) = (self.clone(), conn.clone());
                    if std::thread::Builder::new()
                        .name("net-authorized-rx".into())
                        .spawn(move || stack.drive_upstream_rx(worker, reader))
                        .is_err()
                    {
                        self.reject_conn(conn);
                        return;
                    }
                    writer
                }
                None => {
                    self.reject_conn(conn);
                    return;
                }
            };
            if !data.is_empty() {
                // Track tx bytes, inspect first outbound packet, and lazily attach MITM or VMI TLS
                let (dst_ip, dst_port, outer_sni, eff_domain, proc_info, mitm, vmi_tls) = {
                    let mut c = conn.lock().unwrap();
                    c.bytes_tx += data.len() as u64;
                    let first = !c.inspected_first_tx;
                    if first {
                        c.inspected_first_tx = true;
                        let ip_s = Ipv4Addr::from(c.key.dst_ip).to_string();
                        if let Some(sni) = c.preface.sni.clone().or_else(|| {
                            extract_tls_sni(&data).and_then(|s| preface::normalize_authority(&s))
                        }) {
                            c.sni = Some(sni.clone());
                            if let Some(mon) = &self.monitor {
                                mon.emit(AuditEvent::NetTlsSni {
                                    ts_ms: now_unix_ms(),
                                    ip: ip_s.clone(),
                                    port: c.key.dst_port,
                                    sni,
                                    proc: c.proc.clone(),
                                });
                            }
                        } else if let Some((method, path, host)) = extract_http_request(&data)
                            && let Some(mon) = &self.monitor
                        {
                            mon.emit(AuditEvent::NetHttp {
                                ts_ms: now_unix_ms(),
                                ip: ip_s.clone(),
                                port: c.key.dst_port,
                                method,
                                path,
                                host,
                                proc: c.proc.clone(),
                            });
                        }

                        if c.preface.tls {
                            if let Some(ca) = &self.mitm_ca {
                                let target =
                                    c.sni.clone().or_else(|| c.domain.clone()).unwrap_or(ip_s);
                                let Ok(sess) = ca.start_session(&target) else {
                                    drop(c);
                                    self.reject_conn(conn);
                                    return;
                                };
                                c.mitm = Some(Arc::new(Mutex::new(sess)));
                            } else if let Some(ctx) = &self.vmi_tls {
                                c.vmi_tls =
                                    Some(Arc::new(Mutex::new(VmiTlsInspector::new(ctx.clone()))));
                            }
                        }
                    }
                    (
                        c.key.dst_ip,
                        c.key.dst_port,
                        c.sni.clone(),
                        c.sni.clone().or_else(|| c.domain.clone()),
                        c.proc.clone(),
                        c.mitm.clone(),
                        c.vmi_tls.clone(),
                    )
                };

                if let Some(m) = mitm {
                    let received = m.lock().unwrap().receive_guest_tx(&data);
                    match received {
                        Ok((decrypted, to_guest)) => {
                            if !to_guest.is_empty() {
                                let mut c = conn.lock().unwrap();
                                if c.state != TcpState::Closed {
                                    c.bytes_rx += to_guest.len() as u64;
                                    if !c.enqueue(&to_guest) {
                                        drop(c);
                                        self.reject_conn(conn);
                                        return;
                                    }
                                    self.flush_locked(&mut c);
                                }
                            }
                            let to_forward = if !decrypted.is_empty() {
                                self.emit_decrypted_tls(
                                    dst_ip,
                                    eff_domain,
                                    dst_port,
                                    "mitm",
                                    "tx",
                                    &decrypted,
                                    proc_info.clone(),
                                );
                                // Verify decrypted HTTP Host matches outer SNI and policy before forwarding.
                                let require_http =
                                    !self.cfg.allow_hosts.is_empty() && dst_port == 443;
                                let (approved_bytes, needs_host_approval) = {
                                    let mut c = conn.lock().unwrap();
                                    let filtered = c.mitm_http.filter(
                                        decrypted,
                                        dst_port,
                                        require_http,
                                        |host| {
                                            outer_sni.as_deref().is_none_or(|sni| host == sni)
                                                && (self.cfg.allow_hosts.is_empty()
                                                    || self.name_at_ip(dst_ip, host))
                                        },
                                    );
                                    match filtered {
                                        Ok(bytes) => {
                                            let host_to_ask = if outer_sni.is_none()
                                                && self.ask_net_active()
                                                && !c.mitm_host_approved
                                            {
                                                c.mitm_http.http_host().map(str::to_owned)
                                            } else {
                                                None
                                            };
                                            (bytes, host_to_ask)
                                        }
                                        Err(()) => {
                                            drop(c);
                                            self.reject_conn(conn);
                                            return;
                                        }
                                    }
                                };
                                if let Some(inner_host) = needs_host_approval
                                    && let Some(mon) = &self.monitor
                                {
                                    let ip_addr = Ipv4Addr::from(dst_ip);
                                    let (remember_key, target) =
                                        format_net_target(Some(&inner_host), ip_addr, dst_port);
                                    let dec = mon.request_approval(
                                        ApprovalKind::NetConnect,
                                        &remember_key,
                                        target,
                                        Some(format!("ip={ip_addr} port={dst_port} mitm_host")),
                                    );
                                    if !dec.is_allowed() {
                                        self.reject_conn(conn);
                                        return;
                                    }
                                    conn.lock().unwrap().mitm_host_approved = true;
                                }
                                approved_bytes
                            } else {
                                Vec::new()
                            };
                            match m.lock().unwrap().queue_upstream_tx(&to_forward) {
                                Ok(to_upstream) => {
                                    if !to_upstream.is_empty() && s.write_all(&to_upstream).is_err()
                                    {
                                        should_close = true;
                                    }
                                }
                                Err(_) => {
                                    should_close = true;
                                }
                            }
                        }
                        Err(_) => {
                            should_close = true;
                        }
                    }
                } else {
                    if let Some(v) = vmi_tls {
                        let plains = v.lock().unwrap().observe_tx(&data);
                        for pt in plains {
                            self.emit_decrypted_tls(
                                dst_ip,
                                eff_domain.clone(),
                                dst_port,
                                "vmi",
                                "tx",
                                &pt,
                                proc_info.clone(),
                            );
                        }
                    }
                    if s.write_all(&data).is_err() {
                        should_close = true;
                    }
                }
            }
            if fin {
                let (mitm, dst_port) = {
                    let c = conn.lock().unwrap();
                    (c.mitm.clone(), c.key.dst_port)
                };
                if let Some(m) = mitm {
                    let require_http = !self.cfg.allow_hosts.is_empty() && dst_port == 443;
                    let tail = { conn.lock().unwrap().mitm_http.flush_on_eof(require_http) };
                    match tail {
                        Ok(bytes) => {
                            if !bytes.is_empty()
                                && let Ok(to_up) = m.lock().unwrap().queue_upstream_tx(&bytes)
                                && !to_up.is_empty()
                            {
                                let _ = s.write_all(&to_up);
                            }
                        }
                        Err(()) => {
                            self.reject_conn(conn);
                            return;
                        }
                    }
                    let close_bytes = m.lock().unwrap().on_guest_eof();
                    if !close_bytes.is_empty() {
                        let _ = s.write_all(&close_bytes);
                    }
                }
                let _ = s.shutdown(Shutdown::Write);
            }
        }
        if should_close {
            self.close_conn(conn);
        }
    }

    fn tick_timers(&self) {
        let now = Instant::now();
        let conns: Vec<Arc<Mutex<TcpConn>>> =
            { self.inner.lock().unwrap().tcp.values().cloned().collect() };
        for conn in conns {
            let mut should_close = false;
            let mut sinkhole_idle = None;
            {
                let mut c = conn.lock().unwrap();
                if c.state == TcpState::Closed {
                    continue;
                }
                let key = c.key;
                if let Some(sink) = c.sinkhole.as_mut()
                    && let Some(step) = sink.on_idle_timeout()
                {
                    sinkhole_idle = Some((key, sink.proc_info.clone(), step));
                }
                if c.is_inbound && c.last_activity.elapsed() > INBOUND_FORWARD_IDLE_TIMEOUT {
                    drop(c);
                    self.reject_conn(&conn);
                    continue;
                }
                if ((c.preface.pending() || c.state == TcpState::Connecting)
                    && c.opened_at.elapsed() > Duration::from_secs(30))
                    || (!c.is_inbound
                        && c.state == TcpState::Established
                        && c.bytes_tx == 0
                        && c.opened_at.elapsed() > Duration::from_secs(120))
                {
                    drop(c);
                    self.reject_conn(&conn);
                    continue;
                }
                let Some(dl) = c.deadline else { continue };
                if now < dl {
                    continue;
                }
                c.deadline = None;
                c.retries += 1;
                if c.retries > MAX_RETRIES {
                    self.send_tcp_raw(
                        c.key.dst_ip,
                        c.key.dst_port,
                        c.key.gport,
                        c.snd_nxt,
                        c.rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        &[],
                        &[],
                    );
                    should_close = true;
                } else {
                    c.rto = (c.rto * 2).min(RTO_MAX);
                    if c.state == TcpState::SynSent {
                        c.snd_nxt = c.iss;
                        self.send_syn_locked(&mut c);
                    } else if c.state == TcpState::SynRcvd {
                        c.snd_nxt = c.iss;
                        self.send_syn_ack_locked(&mut c);
                    } else if seq_diff(c.snd_nxt, c.snd_una) > 0 {
                        c.snd_nxt = c.snd_una;
                        c.fin_sent = false;
                        self.flush_locked(&mut c);
                    } else if !c.sendq.is_empty() {
                        let wnd = c.rcv_wnd();
                        self.send_tcp_raw(
                            c.key.dst_ip,
                            c.key.dst_port,
                            c.key.gport,
                            c.snd_una.wrapping_sub(1),
                            c.rcv_nxt,
                            TCP_ACK,
                            wnd,
                            &[],
                            &[],
                        );
                        c.deadline = Some(now + c.rto);
                    }
                }
            }
            if let Some((key, proc_info, step)) = sinkhole_idle {
                self.apply_sinkhole_step(&conn, key, proc_info, step);
            }
            if should_close {
                self.close_conn(&conn);
            }
        }
    }

    fn reject_conn(&self, conn: &Arc<Mutex<TcpConn>>) {
        let c = conn.lock().unwrap();
        self.send_tcp_raw(
            c.key.dst_ip,
            c.key.dst_port,
            c.key.gport,
            c.snd_nxt,
            c.rcv_nxt,
            TCP_RST | TCP_ACK,
            0,
            &[],
            &[],
        );
        drop(c);
        self.close_conn(conn);
    }

    fn close_conn(&self, conn: &Arc<Mutex<TcpConn>>) {
        let summary = {
            let mut c = conn.lock().unwrap();
            if c.state == TcpState::Closed {
                return;
            }
            c.state = TcpState::Closed;
            c.deadline = None;
            if let Some(s) = c.stream.take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            (
                c.key,
                c.domain.clone(),
                c.proc.clone(),
                c.connected_ok,
                c.bytes_tx,
                c.bytes_rx,
                c.opened_at.elapsed().as_millis() as u64,
            )
        };
        let (key, domain, proc_info, connected_ok, bytes_tx, bytes_rx, duration_ms) = summary;
        self.inner.lock().unwrap().tcp.remove(&key);
        if connected_ok && let Some(mon) = &self.monitor {
            mon.emit(AuditEvent::NetClose {
                ts_ms: now_unix_ms(),
                ip: Ipv4Addr::from(key.dst_ip).to_string(),
                domain,
                port: key.dst_port,
                bytes_tx,
                bytes_rx,
                duration_ms,
                proc: proc_info,
            });
        }
    }
}

/// Returns true if `ip` is loopback, RFC1918 private, link-local, CGNAT, broadcast, or reserved.
pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
        || a == 0 || (a == 198 && (18..=19).contains(&b))
        || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
        || a >= 240 // reserved
}

pub fn load_host_resolvers() -> Vec<SocketAddrV4> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver")
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(ip) = tok.parse::<Ipv4Addr>()
            {
                out.push(SocketAddrV4::new(ip, 53));
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53));
        out.push(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53));
    }
    out
}

/// Resolve IPv4 A records directly over UDP port 53 (requires zero `/etc` access after Landlock).
fn resolve_a_records(
    name: &str,
    resolvers: &[SocketAddrV4],
) -> std::io::Result<(Vec<Ipv4Addr>, u32)> {
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return Ok((vec![ip], 60));
    }
    let mut txid = [0u8; 2];
    crate::sandbox::fill_random(&mut txid);

    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&txid);
    q.extend_from_slice(&[0x01, 0x00]); // RD=1
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    q.extend_from_slice(&[0; 6]);
    for label in name.trim_end_matches('.').split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Ok((Vec::new(), 0));
        }
        q.push(lb.len() as u8);
        q.extend_from_slice(lb);
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut resp = [0u8; 1500];

    for resolver in resolvers.iter().take(3) {
        if sock.send_to(&q, resolver).is_err() {
            continue;
        }
        if let Ok((n, source)) = sock.recv_from(&mut resp)
            && source == (*resolver).into()
            && n >= 12
            && resp[0..2] == txid
            && (resp[2] & 0x80) != 0
        {
            if (resp[3] & 0x0f) == 2 {
                continue;
            }
            return Ok(parse_dns_a_answers(&resp[..n]));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "DNS lookup timed out",
    ))
}

fn skip_dns_name(buf: &[u8], mut p: usize) -> Option<usize> {
    let mut jumps = 0;
    while p < buf.len() {
        let b = buf[p];
        if b == 0 {
            return Some(p + 1);
        }
        if (b & 0xc0) == 0xc0 {
            return if p + 2 <= buf.len() {
                Some(p + 2)
            } else {
                None
            };
        }
        p += 1 + (b as usize);
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

fn parse_dns_a_answers(resp: &[u8]) -> (Vec<Ipv4Addr>, u32) {
    let mut ttl = 60;
    let mut out = Vec::new();
    if resp.len() < 12 || (resp[2] & 0x80) == 0 || (resp[3] & 0x0f) != 0 {
        return (out, 0);
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut p = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(resp, p) else {
            return (out, 0);
        };
        if next + 4 > resp.len() {
            return (out, 0);
        }
        p = next + 4;
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(resp, p) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rr_ttl = u32::from_be_bytes(resp[next + 4..next + 8].try_into().unwrap());
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata = next + 10;
        if rdata + rdlen > resp.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ttl = ttl.min(rr_ttl);
            out.push(Ipv4Addr::new(
                resp[rdata],
                resp[rdata + 1],
                resp[rdata + 2],
                resp[rdata + 3],
            ));
        }
        p = rdata + rdlen;
    }
    if out.is_empty() {
        (out, 0)
    } else {
        (out, ttl.max(MIN_DNS_CACHE_TTL_SECS))
    }
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        acc += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        acc += (data[i] as u32) << 8;
    }
    acc
}

fn fold_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn l4_checksum(segment: &[u8], src: u32, dst: u32, proto: u8) -> u16 {
    let pseudo = (src >> 16)
        + (src & 0xffff)
        + (dst >> 16)
        + (dst & 0xffff)
        + (proto as u32)
        + (segment.len() as u32);
    fold_checksum(sum16(segment, pseudo))
}

fn seq_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

fn seq_lt(a: u32, b: u32) -> bool {
    seq_diff(a, b) < 0
}

fn seq_le(a: u32, b: u32) -> bool {
    seq_diff(a, b) <= 0
}

/// Adapter exposing an `Arc<NetStack>` through the [`NetDevice`] trait.
pub struct NetStackDevice(pub Arc<NetStack>);

impl NetDevice for NetStackDevice {
    fn mac(&self) -> [u8; 6] {
        self.0.mac()
    }

    fn rx_len(&self) -> usize {
        self.0.rx_len()
    }

    fn recv_frame(&self) -> Option<Vec<u8>> {
        self.0.recv_frame()
    }

    fn send_frame(&self, frame: &[u8]) {
        self.0.send_frame(frame);
    }

    fn shutdown(&self) {
        self.0.shutdown();
    }
}

/// Build a DHCP OFFER/ACK Ethernet frame for an air-gapped virtual L2 switch port when no
/// host NAT uplink is attached, assigning `assigned_ip` on `10.0.2.0/24`.
pub(crate) fn build_switch_dhcp_reply(frame: &[u8], assigned_ip: u32) -> Option<Vec<u8>> {
    if frame.len() < 34 || u16::from_be_bytes([frame[12], frame[13]]) != ETH_IP {
        return None;
    }
    if (frame[14] >> 4) != 4 || frame[23] != PROTO_UDP {
        return None;
    }
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    let l4 = 14 + ihl;
    if ihl < 20 || frame.len() < l4 + 8 {
        return None;
    }
    let sport = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
    let dport = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
    if sport != 68 || dport != 67 {
        return None;
    }
    let p = &frame[l4 + 8..];
    if p.len() < 240 || p[0] != 1 {
        return None;
    }
    if u32::from_be_bytes([p[236], p[237], p[238], p[239]]) != 0x6382_5363 {
        return None;
    }
    let mut msg_type = 0u8;
    let mut i = 240usize;
    while i < p.len() {
        if p[i] == 255 {
            break;
        }
        if p[i] == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= p.len() {
            break;
        }
        let len = p[i + 1] as usize;
        if p[i] == 53 && len >= 1 && i + 2 < p.len() {
            msg_type = p[i + 2];
        }
        i += 2 + len;
    }
    let reply_type = match msg_type {
        1 => 2,
        3 | 8 => 5,
        _ => return None,
    };

    let mut opts = Vec::with_capacity(64);
    opts.extend_from_slice(&[53, 1, reply_type, 54, 4]);
    opts.extend_from_slice(&GW_IP.to_be_bytes());
    if msg_type != 8 {
        opts.extend_from_slice(&[51, 4]);
        opts.extend_from_slice(&86400u32.to_be_bytes());
    }
    opts.extend_from_slice(&[1, 4]);
    opts.extend_from_slice(&MASK_IP.to_be_bytes());
    opts.extend_from_slice(&[3, 4]);
    opts.extend_from_slice(&GW_IP.to_be_bytes());
    opts.extend_from_slice(&[6, 4]);
    opts.extend_from_slice(&DNS_IP.to_be_bytes());
    opts.extend_from_slice(&[28, 4]);
    opts.extend_from_slice(&(NET_IP | !MASK_IP).to_be_bytes());
    opts.push(255);

    let mut r = vec![0u8; 240 + opts.len()];
    r[0] = 2;
    r[1] = 1;
    r[2] = 6;
    r[4..8].copy_from_slice(&p[4..8]);
    r[10..12].copy_from_slice(&p[10..12]);
    r[12..16].copy_from_slice(&p[12..16]);
    if msg_type != 8 {
        r[16..20].copy_from_slice(&assigned_ip.to_be_bytes());
    }
    r[20..24].copy_from_slice(&GW_IP.to_be_bytes());
    r[28..44].copy_from_slice(&p[28..44]);
    r[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
    r[240..].copy_from_slice(&opts);

    let udp_len = 8 + r.len();
    let mut out = vec![0u8; 34 + udp_len];
    out[0..6].copy_from_slice(&[0xff; 6]);
    out[6..12].copy_from_slice(&GW_MAC);
    out[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
    out[14] = 0x45;
    out[16..18].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    out[18..20].copy_from_slice(&1u16.to_be_bytes());
    out[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
    out[22] = 64;
    out[23] = PROTO_UDP;
    out[26..30].copy_from_slice(&GW_IP.to_be_bytes());
    out[30..34].copy_from_slice(&u32::MAX.to_be_bytes());
    let ip_csum = fold_checksum(sum16(&out[14..34], 0));
    out[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    out[34..36].copy_from_slice(&67u16.to_be_bytes());
    out[36..38].copy_from_slice(&68u16.to_be_bytes());
    out[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[42..42 + r.len()].copy_from_slice(&r);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorized_http_connects_after_the_complete_header() -> std::io::Result<()> {
        // A loopback service stands in for an allowed virtual host.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let stack = NetStack::new_with_resolvers(
            NetConfig {
                enabled: true,
                allow_lan: true,
                allow_hosts: vec!["service.test".into()],
                ..Default::default()
            },
            vec![],
            None,
            Arc::new(|| {}),
        )?;
        let ip = u32::from(Ipv4Addr::LOCALHOST);
        stack.remember_dns(ip, "service.test", 30);
        let key = TcpKey {
            gport: 50001,
            dst_ip: ip,
            dst_port: port,
        };
        let mut syn = [0; 20];
        syn[0..2].copy_from_slice(&key.gport.to_be_bytes());
        syn[2..4].copy_from_slice(&port.to_be_bytes());
        syn[12] = 5 << 4;
        syn[13] = TCP_SYN;
        stack.handle_tcp(&syn, ip, 0, syn.len());
        let conn = stack.inner.lock().unwrap().tcp[&key].clone();
        let ack = conn.lock().unwrap().snd_nxt;
        let head = b"GET / HTTP/1.1\r\n";
        stack.tcp_segment(&conn, 1, ack, TCP_ACK, 4096, head);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        let tail = b"Host: service.test\r\n\r\n";
        stack.tcp_segment(&conn, 1 + head.len() as u32, ack, TCP_ACK, 4096, tail);
        let (mut peer, _) = listener.accept()?;
        peer.set_nonblocking(false)?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut received = vec![0; head.len() + tail.len()];
        peer.read_exact(&mut received)?;
        assert_eq!(received, [head.as_slice(), tail.as_slice()].concat());
        stack.shutdown();
        Ok(())
    }

    #[test]
    fn guest_and_registry_egress_share_special_address_policy() {
        for ip in [
            "0.1.2.3",
            "192.0.0.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
        ] {
            assert!(is_non_public_ipv4(ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_non_public_ipv4("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn non_public_ipv4_blocks_homelab_and_loopback() {
        assert!(is_non_public_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_non_public_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(is_non_public_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_non_public_ipv4(Ipv4Addr::new(172, 16, 0, 5)));
        assert!(is_non_public_ipv4(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(is_non_public_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_non_public_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_non_public_ipv4(Ipv4Addr::new(151, 101, 2, 132)));
    }

    fn build_dns_a_query(txid: u16, name: &str) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&txid.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        q
    }

    #[test]
    fn dns_ask_net_gates_outbound_queries_and_deny_all_refuses_immediately() -> std::io::Result<()>
    {
        use crate::monitor::{ApprovalDecision, MonitorConfig, PauseController};
        use std::sync::atomic::AtomicUsize;

        // Bind a local UDP socket acting as resolver to prove zero packets are sent on deny.
        let resolver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        resolver.set_nonblocking(true)?;
        let resolver_addr = match resolver.local_addr()? {
            std::net::SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };

        let prompts = Arc::new(AtomicUsize::new(0));
        let prompts_cb = Arc::clone(&prompts);
        let mon = Monitor::new(
            MonitorConfig {
                ask_net: true,
                approval_callback: Some(Arc::new(move |req| {
                    assert_eq!(req.kind, ApprovalKind::NetConnect);
                    assert!(req.target.contains("blocked.example"));
                    prompts_cb.fetch_add(1, Ordering::SeqCst);
                    ApprovalDecision::DenyOnce
                })),
                ..MonitorConfig::default()
            },
            PauseController::new(wasmtime::Engine::default()),
        );
        let stack = NetStack::new_with_resolvers(
            NetConfig {
                enabled: true,
                ..Default::default()
            },
            vec![resolver_addr],
            Some(mon),
            Arc::new(|| {}),
        )?;

        let q = build_dns_a_query(0x1234, "blocked.example");
        stack.handle_dns_query(&q, GUEST_IP, 53001, DNS_IP);
        assert_eq!(prompts.load(Ordering::SeqCst), 1);

        let reply = stack.recv_frame().expect("expected DNS REFUSED frame");
        let dns_payload = &reply[42..];
        assert_eq!(dns_payload[3] & 0x0f, 5, "expected RCODE=REFUSED (5)");
        let mut sink = [0u8; 64];
        assert!(
            matches!(resolver.recv_from(&mut sink), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "denied DNS query must not emit any host UDP packet"
        );
        stack.shutdown();

        // deny_all_egress must refuse immediately without invoking approval or sending UDP.
        let deny_prompts = Arc::new(AtomicUsize::new(0));
        let deny_prompts_cb = Arc::clone(&deny_prompts);
        let mon2 = Monitor::new(
            MonitorConfig {
                ask_net: true,
                approval_callback: Some(Arc::new(move |_| {
                    deny_prompts_cb.fetch_add(1, Ordering::SeqCst);
                    ApprovalDecision::AllowOnce
                })),
                ..MonitorConfig::default()
            },
            PauseController::new(wasmtime::Engine::default()),
        );
        let stack2 = NetStack::new_with_resolvers(
            NetConfig {
                enabled: true,
                deny_all_egress: true,
                ..Default::default()
            },
            vec![resolver_addr],
            Some(mon2),
            Arc::new(|| {}),
        )?;
        stack2.handle_dns_query(&q, GUEST_IP, 53002, DNS_IP);
        assert_eq!(deny_prompts.load(Ordering::SeqCst), 0);
        let reply2 = stack2.recv_frame().expect("expected DNS REFUSED frame");
        assert_eq!(reply2[42 + 3] & 0x0f, 5);
        assert!(
            matches!(resolver.recv_from(&mut sink), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
        stack2.shutdown();
        Ok(())
    }

    #[test]
    fn dns_response_checks_qr_rcode_and_clamps_zero_ttl() -> std::io::Result<()> {
        let mut resp = build_dns_a_query(0xabcd, "cdn.example");
        // Set QR=1, RCODE=0, ANCOUNT=1 with TTL=0.
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0xc00cu16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes()); // TTL = 0
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 34]);

        let (ips, ttl) = parse_dns_a_answers(&resp);
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
        assert!(ttl >= MIN_DNS_CACHE_TTL_SECS);

        // QR=0 must be rejected.
        let mut bad_qr = resp.clone();
        bad_qr[2] &= !0x80;
        assert!(parse_dns_a_answers(&bad_qr).0.is_empty());

        // Non-zero RCODE must be rejected.
        let mut bad_rcode = resp.clone();
        bad_rcode[3] = (bad_rcode[3] & 0xf0) | 3; // NXDOMAIN
        assert!(parse_dns_a_answers(&bad_rcode).0.is_empty());

        // remember_dns(ttl=0) must remain valid under --allow-host.
        let stack = NetStack::new_with_resolvers(
            NetConfig {
                enabled: true,
                allow_hosts: vec!["cdn.example".into(), "=exact.example".into()],
                ..Default::default()
            },
            vec![],
            None,
            Arc::new(|| {}),
        )?;
        let ip = u32::from(Ipv4Addr::new(93, 184, 216, 34));
        stack.remember_dns(ip, "cdn.example", 0);
        assert!(stack.is_ip_allowed(ip));
        assert!(stack.name_at_ip(ip, "cdn.example"));
        assert!(stack.is_domain_allowed("sub.cdn.example"));
        assert!(stack.is_domain_allowed("exact.example"));
        assert!(!stack.is_domain_allowed("sub.exact.example"));
        stack.shutdown();
        Ok(())
    }

    #[test]
    fn in_memory_sinkhole_serves_http_and_https_without_host_sockets() -> std::io::Result<()> {
        let ca = MitmCa::generate(false).unwrap();
        let stack = NetStack::new_with_tls(
            NetConfig {
                enabled: true,
                sinkhole: true,
                ..Default::default()
            },
            vec![],
            None,
            None,
            Some(ca.clone()),
            Arc::new(|| {}),
        )?;
        let dst_ip = u32::from(Ipv4Addr::new(198, 18, 1, 10));

        // 1. Cleartext HTTP POST over in-memory sinkhole
        let http_key = TcpKey {
            gport: 51001,
            dst_ip,
            dst_port: 80,
        };
        let mut syn = [0u8; 20];
        syn[0..2].copy_from_slice(&http_key.gport.to_be_bytes());
        syn[2..4].copy_from_slice(&http_key.dst_port.to_be_bytes());
        syn[12] = 5 << 4;
        syn[13] = TCP_SYN;
        stack.handle_tcp(&syn, dst_ip, 0, syn.len());
        let conn = stack.inner.lock().unwrap().tcp[&http_key].clone();
        assert!(conn.lock().unwrap().stream.is_none());
        let ack = conn.lock().unwrap().snd_nxt;
        while stack.recv_frame().is_some() {}

        let req = b"POST /drop HTTP/1.1\r\nHost: sink.invalid\r\nContent-Length: 5\r\n\r\nhello";
        stack.tcp_segment(&conn, 1, ack, TCP_ACK, 4096, req);
        let mut http_rx = Vec::new();
        while let Some(frame) = stack.recv_frame() {
            if frame.len() > 54 {
                let hl = ((frame[34 + 12] >> 4) as usize) * 4;
                http_rx.extend_from_slice(&frame[34 + hl..]);
            }
        }
        let http_text = String::from_utf8_lossy(&http_rx);
        assert!(http_text.contains("200 OK"), "got: {http_text:?}");
        assert!(
            http_text.contains("\"sinkhole\":true"),
            "got: {http_text:?}"
        );

        // 2. HTTPS over in-memory rustls::ServerConnection sinkhole (no host sockets)
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.ca_cert_der()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut tls_client = rustls::ClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from("tls-sink.invalid".to_string()).unwrap(),
        )
        .unwrap();
        tls_client
            .writer()
            .write_all(b"GET /check HTTP/1.1\r\nHost: tls-sink.invalid\r\n\r\n")
            .unwrap();

        let https_key = TcpKey {
            gport: 51002,
            dst_ip,
            dst_port: 443,
        };
        syn[0..2].copy_from_slice(&https_key.gport.to_be_bytes());
        syn[2..4].copy_from_slice(&https_key.dst_port.to_be_bytes());
        stack.handle_tcp(&syn, dst_ip, 0, syn.len());
        let tls_conn = stack.inner.lock().unwrap().tcp[&https_key].clone();
        assert!(tls_conn.lock().unwrap().stream.is_none());
        let mut guest_seq = 1u32;
        let mut guest_ack = tls_conn.lock().unwrap().snd_nxt;
        while stack.recv_frame().is_some() {}

        let mut decrypted_resp = Vec::new();
        for _ in 0..8 {
            let mut out_tls = Vec::new();
            while tls_client.wants_write() {
                tls_client.write_tls(&mut out_tls).unwrap();
            }
            if !out_tls.is_empty() {
                stack.tcp_segment(&tls_conn, guest_seq, guest_ack, TCP_ACK, 65535, &out_tls);
                guest_seq = guest_seq.wrapping_add(out_tls.len() as u32);
            }
            let mut in_tls = Vec::new();
            while let Some(frame) = stack.recv_frame() {
                if frame.len() >= 54 {
                    let hl = ((frame[34 + 12] >> 4) as usize) * 4;
                    let flags = frame[34 + 13];
                    let payload = &frame[34 + hl..];
                    in_tls.extend_from_slice(payload);
                    guest_ack = guest_ack
                        .wrapping_add(payload.len() as u32 + u32::from((flags & TCP_FIN) != 0));
                }
            }
            if !in_tls.is_empty() {
                let mut cur = Cursor::new(&in_tls);
                while (cur.position() as usize) < in_tls.len() {
                    tls_client.read_tls(&mut cur).unwrap();
                    tls_client.process_new_packets().unwrap();
                }
                let mut tmp = [0u8; 4096];
                while let Ok(n) = tls_client.reader().read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    decrypted_resp.extend_from_slice(&tmp[..n]);
                }
            }
            if !decrypted_resp.is_empty() {
                break;
            }
        }
        let https_text = String::from_utf8_lossy(&decrypted_resp);
        assert!(https_text.contains("200 OK"), "got: {https_text:?}");
        assert!(
            https_text.contains("\"sinkhole\":true"),
            "got: {https_text:?}"
        );
        stack.shutdown();
        Ok(())
    }

    #[test]
    fn inbound_port_forwards_use_isolated_worker_budget() -> std::io::Result<()> {
        let stack = NetStack::new_with_resolvers(
            NetConfig {
                enabled: true,
                ..Default::default()
            },
            vec![],
            None,
            Arc::new(|| {}),
        )?;
        // Exhaust the entire inbound forward permit budget.
        let mut held = Vec::new();
        for _ in 0..INBOUND_FORWARD_LIMIT {
            held.push(
                stack
                    .inbound_connections
                    .acquire(INBOUND_FORWARD_LIMIT)
                    .expect("inbound permit"),
            );
        }
        assert!(
            stack
                .inbound_connections
                .acquire(INBOUND_FORWARD_LIMIT)
                .is_none()
        );
        // Outbound NAT permits remain completely unaffected.
        let outbound = stack.connections.acquire(64);
        assert!(outbound.is_some());
        drop(outbound);
        drop(held);
        stack.shutdown();
        Ok(())
    }

    #[test]
    fn ask_net_port80_binds_approval_to_http_host_not_reverse_dns() -> std::io::Result<()> {
        use crate::monitor::{ApprovalDecision, MonitorConfig, PauseController};

        let seen_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_cb = Arc::clone(&seen_targets);
        let mon = Monitor::new(
            MonitorConfig {
                ask_net: true,
                approval_callback: Some(Arc::new(move |req| {
                    seen_cb.lock().unwrap().push(req.target.clone());
                    ApprovalDecision::DenyOnce
                })),
                ..MonitorConfig::default()
            },
            PauseController::new(wasmtime::Engine::default()),
        );
        let stack = NetStack::new_with_resolvers(
            NetConfig {
                enabled: true,
                allow_lan: true,
                ..Default::default()
            },
            vec![],
            Some(mon),
            Arc::new(|| {}),
        )?;

        // Seed reverse-DNS cache with an unrelated tenant on the same IP.
        let ip = u32::from(Ipv4Addr::LOCALHOST);
        stack.remember_dns(ip, "benign.cdn.example", 60);

        let key = TcpKey {
            gport: 52001,
            dst_ip: ip,
            dst_port: 80,
        };
        let mut syn = [0u8; 20];
        syn[0..2].copy_from_slice(&key.gport.to_be_bytes());
        syn[2..4].copy_from_slice(&80u16.to_be_bytes());
        syn[12] = 5 << 4;
        syn[13] = TCP_SYN;
        stack.handle_tcp(&syn, ip, 0, syn.len());

        // On port 80 with ask_net, SYN must NOT prompt before HTTP Host is extracted.
        assert!(seen_targets.lock().unwrap().is_empty());

        let conn = stack.inner.lock().unwrap().tcp[&key].clone();
        let ack = conn.lock().unwrap().snd_nxt;
        let req = b"GET / HTTP/1.1\r\nHost: other-tenant.cdn.example\r\n\r\n";
        stack.tcp_segment(&conn, 1, ack, TCP_ACK, 4096, req);

        // Approval target must reflect the extracted Host header + port, not reverse-DNS.
        assert_eq!(
            *seen_targets.lock().unwrap(),
            vec!["other-tenant.cdn.example:80".to_string()]
        );
        stack.shutdown();
        Ok(())
    }
}

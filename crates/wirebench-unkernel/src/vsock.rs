//! Host virtio-vsock transport (`wasm_driver_vsock_*`) and blocking stream API for `kwtty`
//! (`exec`/PTY) and `9P2000.L` mounts.

use crate::limits::{FrameQueue, Workers};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const VSOCK_HOST_CID: u64 = 2;
pub const VSOCK_GUEST_CID: u64 = 3;
pub const VSOCK_HEADER_SIZE: usize = 44;

const FIRST_HOST_PORT: u32 = 49152;
const DEFAULT_BUF_ALLOC: u32 = 262_144;
const MAX_TOTAL_CONNS: usize = 128;
const MAX_GUEST_CONNS: usize = 64;
const MAX_TOTAL_HANDLERS: usize = 32;
const DEFAULT_LISTENER_CONNS: usize = 16;

const TYPE_STREAM: u16 = 1;

const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;

const SHUTDOWN_RCV: u32 = 1;
const SHUTDOWN_SEND: u32 = 2;

#[derive(Debug, Clone, Copy)]
pub struct VsockHeader {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub pkt_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VsockHeader {
    pub fn decode(pkt: &[u8]) -> Option<Self> {
        if pkt.len() < VSOCK_HEADER_SIZE {
            return None;
        }
        Some(Self {
            src_cid: u64::from_le_bytes(pkt[0..8].try_into().ok()?),
            dst_cid: u64::from_le_bytes(pkt[8..16].try_into().ok()?),
            src_port: u32::from_le_bytes(pkt[16..20].try_into().ok()?),
            dst_port: u32::from_le_bytes(pkt[20..24].try_into().ok()?),
            len: u32::from_le_bytes(pkt[24..28].try_into().ok()?),
            pkt_type: u16::from_le_bytes(pkt[28..30].try_into().ok()?),
            op: u16::from_le_bytes(pkt[30..32].try_into().ok()?),
            flags: u32::from_le_bytes(pkt[32..36].try_into().ok()?),
            buf_alloc: u32::from_le_bytes(pkt[36..40].try_into().ok()?),
            fwd_cnt: u32::from_le_bytes(pkt[40..44].try_into().ok()?),
        })
    }

    pub fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(VSOCK_HEADER_SIZE + payload.len());
        pkt.extend_from_slice(&self.src_cid.to_le_bytes());
        pkt.extend_from_slice(&self.dst_cid.to_le_bytes());
        pkt.extend_from_slice(&self.src_port.to_le_bytes());
        pkt.extend_from_slice(&self.dst_port.to_le_bytes());
        pkt.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        pkt.extend_from_slice(&self.pkt_type.to_le_bytes());
        pkt.extend_from_slice(&self.op.to_le_bytes());
        pkt.extend_from_slice(&self.flags.to_le_bytes());
        pkt.extend_from_slice(&self.buf_alloc.to_le_bytes());
        pkt.extend_from_slice(&self.fwd_cnt.to_le_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Connecting,
    Established,
    Closed,
}

struct ConnInner {
    state: ConnState,
    rx_buf: VecDeque<u8>,
    rx_cnt: u32,
    fwd_cnt: u32,
    sent_fwd: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    peer_shut_send: bool,
    peer_shut_rcv: bool,
    shut_sent: u32,
    error: Option<io::ErrorKind>,
}

struct ConnHandle {
    local_port: u32,
    remote_port: u32,
    guest_initiated: bool,
    inner: Mutex<ConnInner>,
    cv: Condvar,
}

impl ConnHandle {
    fn new(local_port: u32, remote_port: u32, state: ConnState, guest_initiated: bool) -> Self {
        Self {
            local_port,
            remote_port,
            guest_initiated,
            inner: Mutex::new(ConnInner {
                state,
                rx_buf: VecDeque::new(),
                rx_cnt: 0,
                fwd_cnt: 0,
                sent_fwd: 0,
                peer_buf_alloc: 0,
                peer_fwd_cnt: 0,
                tx_cnt: 0,
                peer_shut_send: false,
                peer_shut_rcv: false,
                shut_sent: 0,
                error: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn peer_credit(c: &ConnInner) -> u32 {
        c.peer_buf_alloc
            .saturating_sub(c.tx_cnt.wrapping_sub(c.peer_fwd_cnt))
    }
}

/// Callback invoked by `VsockHost` whenever a packet is queued for the guest (raises IRQ_VSOCK).
type RaiseIrqFn = Arc<dyn Fn() + Send + Sync>;
type ListenerHandler = Arc<dyn Fn(VsockStream) + Send + Sync>;

#[derive(Clone)]
struct ListenerEntry {
    handler: ListenerHandler,
    workers: Arc<Workers>,
    max_conns: usize,
}

struct HostState {
    guest_cid: u64,
    max_payload: usize,
    probed: bool,
    closed: bool,
    next_port: u32,
    to_guest: FrameQueue,
    conns: HashMap<(u32, u32), Arc<ConnHandle>>,
    listeners: HashMap<u32, ListenerEntry>,
}

/// Host-side virtio-vsock multiplexer bridged to `wasm_driver_vsock_*`.
pub struct VsockHost {
    state: Mutex<HostState>,
    handlers: Arc<Workers>,
    raise_irq: RaiseIrqFn,
}

impl VsockHost {
    pub fn new(raise_irq: RaiseIrqFn) -> Arc<Self> {
        Arc::new(Self {
            handlers: Arc::default(),
            state: Mutex::new(HostState {
                guest_cid: VSOCK_GUEST_CID,
                max_payload: 16384,
                probed: false,
                closed: false,
                next_port: FIRST_HOST_PORT,
                to_guest: FrameQueue::default(),
                conns: HashMap::new(),
                listeners: HashMap::new(),
            }),
            raise_irq,
        })
    }

    /// Called from `wasm_driver_vsock_init(guest_cid, rx_max)`.
    pub fn driver_init(&self, guest_cid: u32, rx_max: u32) -> i32 {
        let mut st = self.state.lock().unwrap();
        st.probed = true;
        st.guest_cid = guest_cid as u64;
        if (rx_max as usize) > VSOCK_HEADER_SIZE {
            st.max_payload = ((rx_max as usize) - VSOCK_HEADER_SIZE).min(65536);
        }
        0
    }

    /// Return the `(guest_cid, rx_max)` parameters reported by the guest vsock driver, if probed.
    pub fn driver_params(&self) -> Option<(u32, u32)> {
        let st = self.state.lock().unwrap();
        if st.probed {
            Some((
                st.guest_cid as u32,
                (st.max_payload + VSOCK_HEADER_SIZE) as u32,
            ))
        } else {
            None
        }
    }

    /// Remove a host listener previously registered on `port`.
    pub fn unlisten(&self, port: u32) {
        self.state.lock().unwrap().listeners.remove(&port);
    }

    /// Called from `wasm_driver_vsock_rx_len()`.
    pub fn driver_rx_len(&self) -> i32 {
        let st = self.state.lock().unwrap();
        st.to_guest.front().map(|p| p.len() as i32).unwrap_or(0)
    }

    /// Called from `wasm_driver_vsock_recv()`.
    pub fn driver_recv(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        st.to_guest.pop_front()
    }

    /// Called from `wasm_driver_vsock_send(pkt)` when the guest transmits a packet to the host.
    pub fn driver_send(self: &Arc<Self>, pkt: &[u8]) -> i32 {
        let Some(h) = VsockHeader::decode(pkt) else {
            return 0;
        };
        if h.dst_cid != VSOCK_HOST_CID || (h.len as usize) != pkt.len() - VSOCK_HEADER_SIZE {
            return 0;
        }
        if h.pkt_type != TYPE_STREAM {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        }

        let key = (h.dst_port, h.src_port);
        let existing = { self.state.lock().unwrap().conns.get(&key).cloned() };

        if let Some(conn) = existing {
            if h.op == OP_REQUEST {
                self.reset_conn(&conn);
            } else {
                self.handle_conn_packet(&conn, h, &pkt[VSOCK_HEADER_SIZE..]);
            }
            return 0;
        }

        if h.op != OP_REQUEST {
            if h.op != OP_RST {
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            }
            return 0;
        }

        // Incoming guest connection to a host listener (e.g. port 564 for 9p)
        let listener = {
            self.state
                .lock()
                .unwrap()
                .listeners
                .get(&h.dst_port)
                .cloned()
        };
        let Some(listener) = listener else {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        };

        let Some(port_permit) = listener.workers.acquire(listener.max_conns) else {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        };
        let Some(permit) = self.handlers.acquire(MAX_TOTAL_HANDLERS) else {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        };
        let conn = Arc::new(ConnHandle::new(
            h.dst_port,
            h.src_port,
            ConnState::Established,
            true,
        ));
        {
            let mut c = conn.inner.lock().unwrap();
            c.peer_buf_alloc = h.buf_alloc;
            c.peer_fwd_cnt = h.fwd_cnt;
        }
        {
            let mut st = self.state.lock().unwrap();
            let guest_conns = st.conns.values().filter(|c| c.guest_initiated).count();
            if st.closed
                || st.conns.len() >= MAX_TOTAL_CONNS
                || guest_conns >= MAX_GUEST_CONNS
                || st.conns.contains_key(&key)
            {
                drop(st);
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
                return 0;
            }
            st.conns.insert(key, conn.clone());
        }
        if !self.send_conn_packet(&conn, OP_RESPONSE, 0, &[]) {
            return 0;
        }

        let stream = VsockStream::new(self.clone(), conn.clone());
        let handler = listener.handler;
        if std::thread::Builder::new()
            .name(format!("vsock-accept-{}", h.dst_port))
            .spawn(move || {
                let _permit = permit;
                let _port_permit = port_permit;
                handler(stream);
            })
            .is_err()
        {
            self.reset_conn(&conn);
        }
        0
    }

    /// Register a host listener on `port` (e.g. `564` for 9P2000.L).
    pub fn listen<F>(&self, port: u32, handler: F)
    where
        F: Fn(VsockStream) + Send + Sync + 'static,
    {
        self.listen_with_limit(port, DEFAULT_LISTENER_CONNS, handler);
    }

    /// Register a host listener on `port` with an explicit concurrent handler budget so one
    /// listener cannot exhaust shared host handler or connection capacity.
    pub(crate) fn listen_with_limit<F>(&self, port: u32, max_conns: usize, handler: F)
    where
        F: Fn(VsockStream) + Send + Sync + 'static,
    {
        self.state.lock().unwrap().listeners.insert(
            port,
            ListenerEntry {
                handler: Arc::new(handler),
                workers: Arc::default(),
                max_conns: max_conns.clamp(1, MAX_TOTAL_HANDLERS),
            },
        );
    }

    /// Open a host-initiated stream connection to guest `remote_port` (e.g. `1022` for `kwtty`).
    pub fn connect(
        self: &Arc<Self>,
        remote_port: u32,
        timeout: Duration,
    ) -> io::Result<VsockStream> {
        let conn = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "vsock closed",
                ));
            }
            if st.conns.len() >= MAX_TOTAL_CONNS {
                return Err(io::Error::other("vsock connection limit reached"));
            }
            let mut local = st.next_port;
            while st.listeners.contains_key(&local) || st.conns.contains_key(&(local, remote_port))
            {
                local = if local >= u32::MAX - 1 {
                    FIRST_HOST_PORT
                } else {
                    local + 1
                };
            }
            st.next_port = if local >= u32::MAX - 1 {
                FIRST_HOST_PORT
            } else {
                local + 1
            };
            let c = Arc::new(ConnHandle::new(
                local,
                remote_port,
                ConnState::Connecting,
                false,
            ));
            st.conns.insert((local, remote_port), c.clone());
            c
        };

        self.send_conn_packet(&conn, OP_REQUEST, 0, &[]);

        let deadline = Instant::now() + timeout;
        let mut c = conn.inner.lock().unwrap();
        while c.state == ConnState::Connecting {
            let now = Instant::now();
            if now >= deadline {
                drop(c);
                self.reset_conn(&conn);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("vsock connect to port {remote_port} timed out"),
                ));
            }
            let (guard, _) = conn.cv.wait_timeout(c, deadline - now).unwrap();
            c = guard;
        }
        if c.state == ConnState::Established {
            drop(c);
            Ok(VsockStream::new(self.clone(), conn))
        } else {
            let kind = c.error.unwrap_or(io::ErrorKind::ConnectionRefused);
            Err(io::Error::new(
                kind,
                format!("vsock connect to port {remote_port} refused"),
            ))
        }
    }

    /// Shut down all active vsock connections and wake any blocked readers/writers.
    pub fn shutdown(&self) {
        let conns: Vec<Arc<ConnHandle>> = {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            st.to_guest.clear();
            st.listeners.clear();
            st.conns.drain().map(|(_, c)| c).collect()
        };
        for conn in conns {
            let mut c = conn.inner.lock().unwrap();
            c.state = ConnState::Closed;
            c.error.get_or_insert(io::ErrorKind::ConnectionAborted);
            conn.cv.notify_all();
        }
    }

    /// Wait briefly during host teardown for listener handler threads to release resources.
    pub(crate) fn wait_handlers(&self, timeout: Duration) {
        self.handlers.wait_zero(timeout);
    }

    fn queue_to_guest(&self, pkt: Vec<u8>) -> bool {
        {
            let mut st = self.state.lock().unwrap();
            if st.closed || !st.to_guest.push(pkt) {
                return false;
            }
        }
        (self.raise_irq)();
        true
    }

    fn send_rst(&self, dst_cid: u64, src_port: u32, dst_port: u32, pkt_type: u16) {
        let hdr = VsockHeader {
            src_cid: VSOCK_HOST_CID,
            dst_cid,
            src_port,
            dst_port,
            len: 0,
            pkt_type,
            op: OP_RST,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
        };
        self.queue_to_guest(hdr.encode(&[]));
    }

    fn send_conn_packet(&self, conn: &ConnHandle, op: u16, flags: u32, payload: &[u8]) -> bool {
        let fwd_cnt = {
            let mut c = conn.inner.lock().unwrap();
            c.sent_fwd = c.fwd_cnt;
            c.fwd_cnt
        };
        let guest_cid = self.state.lock().unwrap().guest_cid;
        let hdr = VsockHeader {
            src_cid: VSOCK_HOST_CID,
            dst_cid: guest_cid,
            src_port: conn.local_port,
            dst_port: conn.remote_port,
            len: payload.len() as u32,
            pkt_type: TYPE_STREAM,
            op,
            flags,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt,
        };
        let queued = self.queue_to_guest(hdr.encode(payload));
        if !queued && op != OP_RST {
            self.reset_conn(conn);
        }
        queued
    }

    fn forget(&self, conn: &ConnHandle) {
        let mut st = self.state.lock().unwrap();
        let key = (conn.local_port, conn.remote_port);
        if let Some(cur) = st.conns.get(&key)
            && std::ptr::eq(Arc::as_ptr(cur), conn as *const ConnHandle)
        {
            st.conns.remove(&key);
        }
    }

    fn reset_conn(&self, conn: &ConnHandle) {
        let was_open = {
            let mut c = conn.inner.lock().unwrap();
            if c.state == ConnState::Closed {
                false
            } else {
                c.state = ConnState::Closed;
                c.error.get_or_insert(io::ErrorKind::ConnectionReset);
                conn.cv.notify_all();
                true
            }
        };
        if was_open {
            self.forget(conn);
            self.send_conn_packet(conn, OP_RST, 0, &[]);
        }
    }

    fn handle_conn_packet(&self, conn: &ConnHandle, h: VsockHeader, payload: &[u8]) {
        let mut send_credit_update = false;
        let mut send_rst = false;
        let mut forget = false;

        {
            let mut c = conn.inner.lock().unwrap();
            c.peer_buf_alloc = h.buf_alloc;
            c.peer_fwd_cnt = h.fwd_cnt;

            match h.op {
                OP_RESPONSE if c.state == ConnState::Connecting => {
                    c.state = ConnState::Established;
                }
                OP_RW => {
                    if c.state == ConnState::Established && !payload.is_empty() {
                        if payload.len() > DEFAULT_BUF_ALLOC as usize - c.rx_buf.len() {
                            drop(c);
                            self.reset_conn(conn);
                            return;
                        }
                        c.rx_cnt = c.rx_cnt.wrapping_add(payload.len() as u32);
                        c.rx_buf.extend(payload);
                    }
                }
                OP_SHUTDOWN => {
                    if (h.flags & SHUTDOWN_SEND) != 0 {
                        c.peer_shut_send = true;
                    }
                    if (h.flags & SHUTDOWN_RCV) != 0 {
                        c.peer_shut_rcv = true;
                    }
                    if c.peer_shut_send && c.peer_shut_rcv {
                        c.state = ConnState::Closed;
                        send_rst = true;
                        forget = true;
                    }
                }
                OP_RST => {
                    if c.state == ConnState::Connecting {
                        c.error = Some(io::ErrorKind::ConnectionRefused);
                    } else if !(c.peer_shut_send && (c.shut_sent & SHUTDOWN_SEND) != 0) {
                        c.error = Some(io::ErrorKind::ConnectionReset);
                    }
                    c.state = ConnState::Closed;
                    forget = true;
                }
                OP_CREDIT_REQUEST => {
                    send_credit_update = true;
                }
                OP_CREDIT_UPDATE => {}
                _ => {
                    c.state = ConnState::Closed;
                    c.error = Some(io::ErrorKind::ConnectionReset);
                    send_rst = true;
                    forget = true;
                }
            }
            conn.cv.notify_all();
        }

        if forget {
            self.forget(conn);
        }
        if send_rst {
            self.send_conn_packet(conn, OP_RST, 0, &[]);
        } else if send_credit_update {
            self.send_conn_packet(conn, OP_CREDIT_UPDATE, 0, &[]);
        }
    }
}

/// Blocking bidirectional stream over a guest-host virtio-vsock connection.
#[derive(Clone)]
pub struct VsockStream {
    lease: Arc<StreamLease>,
}

struct StreamLease {
    host: Arc<VsockHost>,
    conn: Arc<ConnHandle>,
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        self.host.reset_conn(&self.conn);
    }
}

fn remaining_time(
    deadline: Option<Instant>,
    message: &'static str,
) -> io::Result<Option<Duration>> {
    let Some(deadline) = deadline else {
        return Ok(None);
    };
    deadline
        .checked_duration_since(Instant::now())
        .filter(|wait| !wait.is_zero())
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, message))
}

impl VsockStream {
    fn new(host: Arc<VsockHost>, conn: Arc<ConnHandle>) -> Self {
        Self {
            lease: Arc::new(StreamLease { host, conn }),
        }
    }
    /// Read available bytes (blocking until >= 1 byte, EOF `Ok(0)`, or error).
    pub fn read_chunk(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (n, need_credit_update) = {
            let mut c = self.lease.conn.inner.lock().unwrap();
            loop {
                let remaining = remaining_time(deadline, "vsock read timed out")?;
                if !c.rx_buf.is_empty() {
                    let take = buf.len().min(c.rx_buf.len());
                    for dst in buf.iter_mut().take(take) {
                        *dst = c.rx_buf.pop_front().unwrap();
                    }
                    c.fwd_cnt = c.fwd_cnt.wrapping_add(take as u32);
                    let in_flight = c.rx_cnt.wrapping_sub(c.sent_fwd);
                    let need_update = c.state == ConnState::Established
                        && DEFAULT_BUF_ALLOC.saturating_sub(in_flight) < DEFAULT_BUF_ALLOC / 2
                        && c.fwd_cnt != c.sent_fwd;
                    break (take, need_update);
                }
                if c.peer_shut_send {
                    return Ok(0);
                }
                if c.state == ConnState::Closed {
                    if let Some(kind) = c.error {
                        return Err(io::Error::new(kind, "vsock connection closed"));
                    }
                    return Ok(0);
                }
                if let Some(wait) = remaining {
                    let (g, _) = self.lease.conn.cv.wait_timeout(c, wait).unwrap();
                    c = g;
                } else {
                    c = self.lease.conn.cv.wait(c).unwrap();
                }
            }
        };

        if need_credit_update {
            self.lease
                .host
                .send_conn_packet(&self.lease.conn, OP_CREDIT_UPDATE, 0, &[]);
        }
        Ok(n)
    }

    /// Read exact `buf.len()` bytes.
    pub fn read_exact_deadline(
        &self,
        mut buf: &mut [u8],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read_chunk(buf, deadline)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vsock unexpected EOF",
                ));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    /// Write all of `data` respecting peer credit flow control and `max_payload`.
    pub fn write_all_deadline(&self, mut data: &[u8], deadline: Option<Instant>) -> io::Result<()> {
        let max_payload = self.lease.host.state.lock().unwrap().max_payload;
        while !data.is_empty() {
            let chunk_len = {
                let mut c = self.lease.conn.inner.lock().unwrap();
                let mut asked_credit = false;
                loop {
                    let remaining = remaining_time(deadline, "vsock write timed out")?;
                    if c.state == ConnState::Closed {
                        return Err(io::Error::new(
                            c.error.unwrap_or(io::ErrorKind::BrokenPipe),
                            "vsock closed",
                        ));
                    }
                    if c.peer_shut_rcv {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "guest shut down receive side",
                        ));
                    }
                    let credit = ConnHandle::peer_credit(&c) as usize;
                    if credit > 0 {
                        let n = credit.min(max_payload).min(data.len());
                        c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
                        break n;
                    }
                    if !asked_credit {
                        asked_credit = true;
                        drop(c);
                        self.lease.host.send_conn_packet(
                            &self.lease.conn,
                            OP_CREDIT_REQUEST,
                            0,
                            &[],
                        );
                        c = self.lease.conn.inner.lock().unwrap();
                        continue;
                    }
                    let interval = Duration::from_millis(200);
                    let wait = remaining.unwrap_or(interval).min(interval);
                    let (g, res) = self.lease.conn.cv.wait_timeout(c, wait).unwrap();
                    c = g;
                    if res.timed_out() {
                        asked_credit = false;
                    }
                }
            };
            if !self
                .lease
                .host
                .send_conn_packet(&self.lease.conn, OP_RW, 0, &data[..chunk_len])
            {
                return Err(io::Error::other("vsock transmit queue is full or closed"));
            }
            data = &data[chunk_len..];
        }
        Ok(())
    }

    pub fn shutdown_write(&self) {
        let should_send = {
            let mut c = self.lease.conn.inner.lock().unwrap();
            if c.state != ConnState::Established || (c.shut_sent & SHUTDOWN_SEND) != 0 {
                None
            } else {
                c.shut_sent |= SHUTDOWN_SEND;
                Some(c.shut_sent)
            }
        };
        if let Some(flags) = should_send {
            self.lease
                .host
                .send_conn_packet(&self.lease.conn, OP_SHUTDOWN, flags, &[]);
        }
    }

    pub fn close(&self) {
        let send_shut = {
            let mut c = self.lease.conn.inner.lock().unwrap();
            if c.state == ConnState::Closed {
                false
            } else {
                c.shut_sent = SHUTDOWN_RCV | SHUTDOWN_SEND;
                c.state = ConnState::Closed;
                self.lease.conn.cv.notify_all();
                true
            }
        };
        if send_shut {
            self.lease.host.forget(&self.lease.conn);
            self.lease.host.send_conn_packet(
                &self.lease.conn,
                OP_SHUTDOWN,
                SHUTDOWN_RCV | SHUTDOWN_SEND,
                &[],
            );
        }
    }

    pub fn reset(&self) {
        self.lease.host.reset_conn(&self.lease.conn);
    }

    /// Read up to `buf.len()` bytes from this vsock stream with an optional deadline.
    pub fn read_deadline(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        self.read_chunk(buf, deadline)
    }
}

impl io::Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_chunk(buf, None)
    }
}

impl io::Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all_deadline(buf, None)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Host-side vsock listener accepting incoming connections from guest programs (CID 2, `port`).
pub struct VsockListener {
    host: Arc<VsockHost>,
    port: u32,
    rx: std::sync::mpsc::Receiver<VsockStream>,
}

impl VsockListener {
    pub fn bind(host: &Arc<VsockHost>, port: u32) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        host.listen(port, move |stream| {
            if let Err(
                std::sync::mpsc::TrySendError::Full(stream)
                | std::sync::mpsc::TrySendError::Disconnected(stream),
            ) = tx.try_send(stream)
            {
                stream.reset();
            }
        });
        Self {
            host: host.clone(),
            port,
            rx,
        }
    }

    pub fn port(&self) -> u32 {
        self.port
    }

    /// Wait up to `timeout` for a guest connection on this vsock port.
    pub fn accept(&self, timeout: Duration) -> io::Result<VsockStream> {
        self.rx.recv_timeout(timeout).map_err(|e| match e {
            std::sync::mpsc::RecvTimeoutError::Timeout => {
                io::Error::new(io::ErrorKind::TimedOut, "vsock accept timed out")
            }
            std::sync::mpsc::RecvTimeoutError::Disconnected => {
                io::Error::new(io::ErrorKind::ConnectionAborted, "vsock listener closed")
            }
        })
    }
}

impl Drop for VsockListener {
    fn drop(&mut self) {
        self.host.unlisten(self.port);
        for stream in self.rx.try_iter() {
            stream.reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_the_last_stream_releases_the_connection() {
        let host = VsockHost::new(Arc::new(|| {}));
        let conn = Arc::new(ConnHandle::new(1, 2, ConnState::Established, false));
        host.state
            .lock()
            .unwrap()
            .conns
            .insert((1, 2), conn.clone());
        let stream = VsockStream::new(host.clone(), conn);
        let clone = stream.clone();
        drop(stream);
        assert_eq!(host.state.lock().unwrap().conns.len(), 1);
        drop(clone);
        assert!(host.state.lock().unwrap().conns.is_empty());
    }

    #[test]
    fn ready_vsock_io_respects_expired_deadlines() {
        let host = VsockHost::new(Arc::new(|| {}));
        let conn = Arc::new(ConnHandle::new(4000, 1022, ConnState::Established, false));
        {
            let mut state = conn.inner.lock().unwrap();
            state.rx_buf.push_back(1);
            state.peer_buf_alloc = 1;
        }
        let stream = VsockStream::new(host, conn);
        let deadline = Some(Instant::now());
        assert_eq!(
            stream.read_chunk(&mut [0], deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream
                .write_all_deadline(&[1], deadline)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn bounded_listener_does_not_starve_host_connect_capacity() {
        let host = VsockHost::new(Arc::new(|| {}));
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
        let hold_rx = Arc::new(Mutex::new(hold_rx));
        host.listen_with_limit(564, 2, move |_stream| {
            let _ = hold_rx.lock().unwrap().recv_timeout(Duration::from_secs(2));
        });
        let req = |src_port: u32| {
            VsockHeader {
                src_cid: VSOCK_GUEST_CID,
                dst_cid: VSOCK_HOST_CID,
                src_port,
                dst_port: 564,
                len: 0,
                pkt_type: TYPE_STREAM,
                op: OP_REQUEST,
                flags: 0,
                buf_alloc: DEFAULT_BUF_ALLOC,
                fwd_cnt: 0,
            }
            .encode(&[])
        };
        for src_port in 10_000..10_006 {
            host.driver_send(&req(src_port));
        }
        let mut responses = 0usize;
        let mut resets = 0usize;
        while let Some(pkt) = host.driver_recv() {
            let hdr = VsockHeader::decode(&pkt).unwrap();
            match hdr.op {
                OP_RESPONSE => responses += 1,
                OP_RST => resets += 1,
                _ => {}
            }
        }
        assert_eq!(responses, 2);
        assert_eq!(resets, 4);
        // Host-initiated connection table remains available even while listener is saturated.
        assert!(host.state.lock().unwrap().conns.len() < MAX_TOTAL_CONNS);
        let _ = hold_tx.send(());
        let _ = hold_tx.send(());
        host.shutdown();
    }

    mod properties {
        use super::*;
        use hegel::{TestCase, generators as gs};

        #[hegel::test(test_cases = 128)]
        fn stream_packets_preserve_header_fields_and_payload(tc: TestCase) {
            let from_host = tc.draw(gs::booleans());
            let data_frame = tc.draw(gs::booleans());
            let (src_cid, dst_cid) = if from_host {
                (VSOCK_HOST_CID, VSOCK_GUEST_CID)
            } else {
                (VSOCK_GUEST_CID, VSOCK_HOST_CID)
            };
            let (op, flags, payload) = if data_frame {
                (OP_RW, 0, tc.draw(gs::binary().min_size(1).max_size(512)))
            } else {
                let flags = tc.draw(
                    gs::integers::<u32>()
                        .min_value(SHUTDOWN_RCV)
                        .max_value(SHUTDOWN_RCV | SHUTDOWN_SEND),
                );
                (OP_SHUTDOWN, flags, Vec::new())
            };
            let header = VsockHeader {
                src_cid,
                dst_cid,
                src_port: tc.draw(gs::integers::<u32>().min_value(1)),
                dst_port: tc.draw(gs::integers::<u32>().min_value(1)),
                len: 0,
                pkt_type: TYPE_STREAM,
                op,
                flags,
                buf_alloc: tc.draw(gs::integers::<u32>()),
                fwd_cnt: tc.draw(gs::integers::<u32>()),
            };
            let wire = header.encode(&payload);
            assert_eq!(wire.len(), VSOCK_HEADER_SIZE + payload.len());
            assert_eq!(&wire[16..20], &header.src_port.to_le_bytes());
            assert_eq!(&wire[24..28], &(payload.len() as u32).to_le_bytes());
            assert_eq!(&wire[VSOCK_HEADER_SIZE..], payload);

            let decoded = VsockHeader::decode(&wire).unwrap();
            assert_eq!(
                (
                    decoded.src_cid,
                    decoded.dst_cid,
                    decoded.src_port,
                    decoded.dst_port
                ),
                (
                    header.src_cid,
                    header.dst_cid,
                    header.src_port,
                    header.dst_port
                )
            );
            assert_eq!(decoded.len as usize, payload.len());
            assert_eq!(
                (decoded.pkt_type, decoded.op, decoded.flags),
                (TYPE_STREAM, op, flags)
            );
            assert_eq!(
                (decoded.buf_alloc, decoded.fwd_cnt),
                (header.buf_alloc, header.fwd_cnt)
            );
        }
    }
}

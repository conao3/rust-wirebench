//! Structured `exec` and interactive PTY client speaking `unkernel`'s `kwtty` binary protocol
//! over virtio-vsock port `1022`.

use crate::vsock::{VsockHost, VsockStream};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use wasmtime::{Result, bail, format_err};

pub const TTY_PORT: u32 = 1022;
const TTY_VERSION: u16 = 1;
const TTY_MAX_WRITE: usize = 4096;
const TTY_MAX_PAYLOAD: usize = 65535;
const OPENED_SIZE: usize = 14;

const FRAME_OPEN: u8 = 1;
const FRAME_DATA: u8 = 2;
const FRAME_RESIZE: u8 = 3;
const FRAME_EXIT: u8 = 4;
const FRAME_ERROR: u8 = 5;
const FRAME_SIGNAL: u8 = 6;
const FRAME_STDIN_EOF: u8 = 7;
const FRAME_STDERR: u8 = 8;

const OPT_CONNECT: u8 = 134;
const FEATURE_CONNECT: u32 = 2;

/// Options for executing a command inside the guest Linux VM via `kwtty`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOptions {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin: Option<Vec<u8>>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_buffer_bytes: Option<usize>,
}

impl ExecOptions {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            user: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: Some(30_000),
            max_buffer_bytes: Some(64 << 20),
        }
    }

    pub fn shell(cmd: impl Into<String>) -> Self {
        Self::new("sh", ["-c", &cmd.into()])
    }
}

/// Captured output and exit status of a guest `exec` invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub pid: u32,
}

impl ExecResult {
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn encode_frame(ftype: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > TTY_MAX_PAYLOAD {
        bail!(
            "kwtty frame payload {} exceeds {}",
            payload.len(),
            TTY_MAX_PAYLOAD
        );
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn push_opt(buf: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<()> {
    if value.len() > TTY_MAX_PAYLOAD {
        bail!("kwtty option {tag} value too large ({} bytes)", value.len());
    }
    buf.push(tag);
    buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
    buf.extend_from_slice(value);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encode_open_payload(
    cols: u16,
    rows: u16,
    pipes: bool,
    term: Option<&str>,
    program: Option<&str>,
    args: &[String],
    cwd: Option<&str>,
    user: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&TTY_VERSION.to_le_bytes());
    out.extend_from_slice(&rows.to_le_bytes());
    out.extend_from_slice(&cols.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // xpixel
    out.extend_from_slice(&0u16.to_le_bytes()); // ypixel

    if let Some(t) = term {
        push_opt(&mut out, 1, t.as_bytes())?;
    }
    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            bail!("kwtty invalid env variable {k:?}");
        }
        let kv = format!("{k}={v}");
        push_opt(&mut out, 2, kv.as_bytes())?;
    }
    if let Some(prog) = program {
        if prog.is_empty() || prog.contains('\0') {
            bail!("kwtty invalid program {prog:?}");
        }
        push_opt(&mut out, 131, prog.as_bytes())?;
        for a in args {
            if a.contains('\0') {
                bail!("kwtty argument contains NUL");
            }
            push_opt(&mut out, 131, a.as_bytes())?;
        }
    }
    if let Some(dir) = cwd {
        if dir.is_empty() || dir.contains('\0') {
            bail!("kwtty invalid cwd {dir:?}");
        }
        push_opt(&mut out, 132, dir.as_bytes())?;
    }
    if pipes {
        push_opt(&mut out, 133, &[])?;
    }
    let u = user.unwrap_or("");
    if u.contains('\0') || u.contains(':') || u.contains('\n') {
        bail!("kwtty invalid user {u:?}");
    }
    let user_tag = if u.is_empty() || u == "root" || u == "0" {
        7
    } else {
        7 | 128
    };
    push_opt(&mut out, user_tag, u.as_bytes())?;

    if out.len() > TTY_MAX_PAYLOAD {
        bail!("kwtty OPEN payload too large ({} bytes)", out.len());
    }
    Ok(out)
}

fn sanitize_error_msg(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() && c != '\t' && c != '\n' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn read_frame(stream: &VsockStream, deadline: Option<Instant>) -> io::Result<(u8, u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    stream.read_exact_deadline(&mut hdr, deadline)?;
    let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact_deadline(&mut payload, deadline)?;
    }
    Ok((hdr[0], hdr[1], payload))
}

fn connect_kwtty_retry(vsock: &Arc<VsockHost>, deadline: Instant) -> Result<VsockStream> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            bail!("kwtty: timed out waiting for guest terminal server on vsock port {TTY_PORT}");
        }
        let rem = deadline - now;
        match vsock.connect(TTY_PORT, rem) {
            Ok(stream) => return Ok(stream),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                let sleep_for = Duration::from_millis(15)
                    .min(deadline.saturating_duration_since(Instant::now()));
                if sleep_for.is_zero() {
                    bail!(
                        "kwtty: timed out waiting for guest terminal server on vsock port {TTY_PORT}"
                    );
                }
                std::thread::sleep(sleep_for);
            }
            Err(e) => return Err(format_err!("kwtty connect failed: {e}")),
        }
    }
}

fn read_opened(stream: &VsockStream, deadline: Option<Instant>) -> Result<u32> {
    loop {
        let (ftype, flags, payload) = read_frame(stream, deadline)
            .map_err(|e| format_err!("kwtty failed reading OPENED: {e}"))?;
        match ftype {
            FRAME_OPEN => {
                if payload.len() < OPENED_SIZE {
                    bail!("kwtty short OPENED frame ({} bytes)", payload.len());
                }
                let ver = u16::from_le_bytes([payload[0], payload[1]]);
                if ver != TTY_VERSION {
                    bail!("kwtty unsupported version {ver}");
                }
                let pid = u32::from_le_bytes([payload[6], payload[7], payload[8], payload[9]]);
                return Ok(pid);
            }
            FRAME_ERROR => {
                bail!("kwtty: {}", sanitize_error_msg(&payload));
            }
            _ => {
                if ftype == FRAME_DATA || ftype == FRAME_EXIT || (flags & 1) != 0 {
                    bail!("kwtty unexpected frame {ftype} before OPENED");
                }
            }
        }
    }
}

fn abort_exec(stream: &VsockStream) {
    if let Ok(kill) = encode_frame(FRAME_SIGNAL, 1, b"KILL") {
        let deadline = Instant::now() + Duration::from_millis(100);
        let _ = stream.write_all_deadline(&kill, Some(deadline));
    }
    stream.reset();
}

/// Connect directly to a TCP port listening on the guest's loopback (`127.0.0.1:guest_port`)
/// through `kwtty` over `vsock` — requires **zero** guest networking (`--net` can stay off).
///
/// Once the handshake completes, the returned [`VsockStream`] carries the guest TCP stream
/// byte-for-byte (supports `std::io::Read` and `std::io::Write`).
pub fn connect_guest_tcp(
    vsock: &Arc<VsockHost>,
    guest_port: u16,
    timeout: Duration,
) -> Result<VsockStream> {
    if guest_port == 0 {
        bail!("kwtty connect_guest_tcp: guest_port must be 1..=65535");
    }
    let deadline = Instant::now() + timeout;
    let stream = connect_kwtty_retry(vsock, deadline)?;

    let mut payload = Vec::with_capacity(16);
    payload.extend_from_slice(&TTY_VERSION.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes()); // rows
    payload.extend_from_slice(&0u16.to_le_bytes()); // cols
    payload.extend_from_slice(&0u16.to_le_bytes()); // xpixel
    payload.extend_from_slice(&0u16.to_le_bytes()); // ypixel
    push_opt(&mut payload, OPT_CONNECT, &guest_port.to_le_bytes())?;

    let frame = encode_frame(FRAME_OPEN, 0, &payload)?;
    stream
        .write_all_deadline(&frame, Some(deadline))
        .map_err(|e| format_err!("kwtty connect send OPEN failed: {e}"))?;

    loop {
        let (ftype, flags, reply) = read_frame(&stream, Some(deadline))
            .map_err(|e| format_err!("kwtty connect failed reading OPENED: {e}"))?;
        match ftype {
            FRAME_OPEN => {
                if reply.len() < OPENED_SIZE {
                    stream.close();
                    bail!("kwtty short OPENED frame ({} bytes)", reply.len());
                }
                let ver = u16::from_le_bytes([reply[0], reply[1]]);
                let features = u32::from_le_bytes([reply[2], reply[3], reply[4], reply[5]]);
                if ver != TTY_VERSION || (features & FEATURE_CONNECT) == 0 {
                    stream.close();
                    bail!(
                        "kwtty guest does not support O_CONNECT (ver={ver}, features={features:#x})"
                    );
                }
                return Ok(stream);
            }
            FRAME_ERROR => {
                stream.close();
                bail!(
                    "kwtty connect(127.0.0.1:{guest_port}): {}",
                    sanitize_error_msg(&reply)
                );
            }
            _ => {
                if ftype == FRAME_DATA || ftype == FRAME_EXIT || (flags & 1) != 0 {
                    stream.close();
                    bail!("kwtty unexpected frame {ftype} before connect OPENED");
                }
            }
        }
    }
}

/// Run a command inside the guest Linux VM over `kwtty` pipes (`stdout` + `stderr` separated).
pub fn exec_subprocess(vsock: &Arc<VsockHost>, opts: &ExecOptions) -> Result<ExecResult> {
    if opts.program.is_empty() {
        bail!("kwtty: exec requires a non-empty program name");
    }
    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(30_000));
    let max_buf = opts.max_buffer_bytes.unwrap_or(64 << 20);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| format_err!("kwtty: timeout_ms is out of range"))?;

    let stream = connect_kwtty_retry(vsock, deadline)?;
    let open_payload = encode_open_payload(
        0,
        0,
        true,
        None,
        Some(&opts.program),
        &opts.args,
        opts.cwd.as_deref(),
        opts.user.as_deref(),
        &opts.env,
    )?;
    let open_frame = encode_frame(FRAME_OPEN, 0, &open_payload)?;
    stream
        .write_all_deadline(&open_frame, Some(deadline))
        .map_err(|e| format_err!("kwtty write OPEN failed: {e}"))?;

    let pid = match read_opened(&stream, Some(deadline)) {
        Ok(pid) => pid,
        Err(e) => {
            stream.reset();
            return Err(e);
        }
    };

    // Feed optional stdin + EOF in a small helper thread so large stdin cannot deadlock stdout
    let stdin_data = opts.stdin.clone();
    let tx_stream = stream.clone();
    let tx_handle = std::thread::Builder::new()
        .name("kwtty-stdin".into())
        .spawn(move || {
            if let Some(bytes) = stdin_data {
                for chunk in bytes.chunks(TTY_MAX_WRITE) {
                    if let Ok(frame) = encode_frame(FRAME_DATA, 0, chunk)
                        && tx_stream
                            .write_all_deadline(&frame, Some(deadline))
                            .is_err()
                    {
                        return;
                    }
                }
            }
            if let Ok(eof) = encode_frame(FRAME_STDIN_EOF, 0, &[]) {
                let _ = tx_stream.write_all_deadline(&eof, Some(deadline));
            }
        })
        .ok();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = None;
    let mut signal = None;
    let mut loop_err: Option<wasmtime::Error> = None;

    loop {
        match read_frame(&stream, Some(deadline)) {
            Ok((ftype, flags, payload)) => match ftype {
                FRAME_DATA => {
                    if stdout.len() + payload.len() > max_buf {
                        abort_exec(&stream);
                        loop_err = Some(format_err!(
                            "kwtty: stdout exceeded max_buffer_bytes ({max_buf})"
                        ));
                        break;
                    }
                    stdout.extend_from_slice(&payload);
                }
                FRAME_STDERR => {
                    if stderr.len() + payload.len() > max_buf {
                        abort_exec(&stream);
                        loop_err = Some(format_err!(
                            "kwtty: stderr exceeded max_buffer_bytes ({max_buf})"
                        ));
                        break;
                    }
                    stderr.extend_from_slice(&payload);
                }
                FRAME_EXIT => {
                    if payload.len() >= 2 {
                        match payload[0] {
                            0 => exit_code = Some(payload[1] as i32),
                            1 => signal = Some(payload[1] as i32),
                            _ => {}
                        }
                    }
                    break;
                }
                FRAME_ERROR => {
                    stream.reset();
                    loop_err = Some(format_err!("kwtty: {}", sanitize_error_msg(&payload)));
                    break;
                }
                _ => {
                    if (flags & 1) != 0 {
                        stream.reset();
                        loop_err = Some(format_err!("kwtty unknown critical frame {ftype}"));
                        break;
                    }
                }
            },
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                abort_exec(&stream);
                loop_err = Some(format_err!(
                    "kwtty: command timed out after {} ms",
                    timeout.as_millis()
                ));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                stream.reset();
                loop_err = Some(format_err!(
                    "kwtty: unexpected EOF before receiving EXIT frame"
                ));
                break;
            }
            Err(e) => {
                stream.reset();
                loop_err = Some(format_err!("kwtty read error: {e}"));
                break;
            }
        }
    }

    if loop_err.is_none() {
        stream.close();
    }
    if let Some(h) = tx_handle {
        let _ = h.join();
    }
    if let Some(err) = loop_err {
        return Err(err);
    }

    Ok(ExecResult {
        stdout,
        stderr,
        exit_code,
        signal,
        pid,
    })
}

/// Interactive PTY session over `kwtty` (for `unkernel-rs shell`).
pub fn run_interactive_pty(
    vsock: &Arc<VsockHost>,
    cols: u16,
    rows: u16,
    user: Option<&str>,
    cwd: Option<&str>,
    program: Option<&str>,
    args: &[String],
) -> Result<i32> {
    use std::io::{Read, Write};

    let deadline = Instant::now() + Duration::from_secs(30);
    let stream = connect_kwtty_retry(vsock, deadline)?;
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string());
    let open_payload = encode_open_payload(
        cols,
        rows,
        false,
        Some(&term),
        program,
        args,
        cwd,
        user,
        &BTreeMap::new(),
    )?;
    let open_frame = encode_frame(FRAME_OPEN, 0, &open_payload)?;
    stream
        .write_all_deadline(&open_frame, Some(deadline))
        .map_err(|e| format_err!("kwtty PTY write OPEN failed: {e}"))?;
    let _pid = read_opened(&stream, Some(deadline))?;

    // Send an initial resize frame cleanly
    let mut sz = Vec::with_capacity(8);
    sz.extend_from_slice(&rows.to_le_bytes());
    sz.extend_from_slice(&cols.to_le_bytes());
    sz.extend_from_slice(&0u16.to_le_bytes());
    sz.extend_from_slice(&0u16.to_le_bytes());
    let _ = stream.write_all_deadline(&encode_frame(FRAME_RESIZE, 0, &sz)?, None);

    // Forward host stdin -> guest PTY
    let tx_stream = stream.clone();
    std::thread::Builder::new()
        .name("kwtty-pty-stdin".into())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 1024];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Ok(frame) = encode_frame(FRAME_DATA, 0, &buf[..n])
                    && tx_stream.write_all_deadline(&frame, None).is_err()
                {
                    break;
                }
            }
        })
        .ok();

    let mut exit_code = 0i32;
    loop {
        match read_frame(&stream, None) {
            Ok((FRAME_DATA, _, payload)) => {
                let mut out = io::stdout().lock();
                let _ = out.write_all(&payload);
                let _ = out.flush();
            }
            Ok((FRAME_EXIT, _, payload)) => {
                if payload.len() >= 2 {
                    exit_code = if payload[0] == 0 {
                        payload[1] as i32
                    } else {
                        128 + payload[1] as i32
                    };
                }
                break;
            }
            Ok((FRAME_ERROR, _, payload)) => {
                stream.reset();
                bail!("kwtty PTY error: {}", sanitize_error_msg(&payload));
            }
            Ok(_) => {}
            Err(e) => {
                stream.reset();
                bail!("kwtty PTY stream closed before EXIT frame: {e}");
            }
        }
    }
    stream.close();
    Ok(exit_code)
}

/// Raw non-PTY bidirectional stdio bridge over `kwtty` (`pipes = true`).
///
/// Forwards host `stdin` -> guest `stdin` (with clean `FRAME_STDIN_EOF` on EOF),
/// guest `stdout` -> host `stdout` (flushed immediately per frame, zero `\r\n` mangling),
/// and guest `stderr` -> host `stderr`. Ideal for sandboxing JSON-RPC stdio MCP servers
/// (`unkernel-rs wrap-mcp`).
pub fn run_stdio_pipes(vsock: &Arc<VsockHost>, opts: &ExecOptions) -> Result<i32> {
    use std::io::{Read, Write};

    let deadline = Instant::now() + Duration::from_secs(30);
    let stream = connect_kwtty_retry(vsock, deadline)?;
    let open_payload = encode_open_payload(
        0,
        0,
        true,
        None,
        Some(&opts.program),
        &opts.args,
        opts.cwd.as_deref(),
        opts.user.as_deref(),
        &opts.env,
    )?;
    let open_frame = encode_frame(FRAME_OPEN, 0, &open_payload)?;
    stream
        .write_all_deadline(&open_frame, Some(deadline))
        .map_err(|e| format_err!("kwtty stdio write OPEN failed: {e}"))?;
    let _pid = read_opened(&stream, Some(deadline))?;

    let tx_stream = stream.clone();
    std::thread::Builder::new()
        .name("kwtty-stdio-stdin".into())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 4096];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Ok(frame) = encode_frame(FRAME_DATA, 0, &buf[..n])
                    && tx_stream.write_all_deadline(&frame, None).is_err()
                {
                    return;
                }
            }
            if let Ok(eof) = encode_frame(FRAME_STDIN_EOF, 0, &[]) {
                let _ = tx_stream.write_all_deadline(&eof, None);
            }
        })
        .ok();

    let mut exit_code = 0i32;
    loop {
        match read_frame(&stream, None) {
            Ok((FRAME_DATA, _, payload)) => {
                let mut out = io::stdout().lock();
                if out.write_all(&payload).is_err() || out.flush().is_err() {
                    break;
                }
            }
            Ok((FRAME_STDERR, _, payload)) => {
                let mut err = io::stderr().lock();
                let _ = err.write_all(&payload);
                let _ = err.flush();
            }
            Ok((FRAME_EXIT, _, payload)) => {
                if payload.len() >= 2 {
                    exit_code = if payload[0] == 0 {
                        payload[1] as i32
                    } else {
                        128 + payload[1] as i32
                    };
                }
                break;
            }
            Ok((FRAME_ERROR, _, payload)) => {
                stream.reset();
                bail!("kwtty stdio error: {}", sanitize_error_msg(&payload));
            }
            Ok(_) => {}
            Err(e) => {
                stream.reset();
                bail!("kwtty stdio stream closed before EXIT frame: {e}");
            }
        }
    }
    stream.close();
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vsock::VSOCK_HEADER_SIZE;

    fn make_vsock_pkt(src_port: u32, dst_port: u32, op: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; VSOCK_HEADER_SIZE + payload.len()];
        pkt[0..8].copy_from_slice(&3u64.to_le_bytes()); // src_cid = guest
        pkt[8..16].copy_from_slice(&2u64.to_le_bytes()); // dst_cid = host
        pkt[16..20].copy_from_slice(&src_port.to_le_bytes());
        pkt[20..24].copy_from_slice(&dst_port.to_le_bytes());
        pkt[24..28].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        pkt[28..30].copy_from_slice(&1u16.to_le_bytes()); // VIRTIO_VSOCK_TYPE_STREAM
        pkt[30..32].copy_from_slice(&op.to_le_bytes());
        pkt[36..40].copy_from_slice(&65536u32.to_le_bytes()); // buf_alloc
        pkt[VSOCK_HEADER_SIZE..].copy_from_slice(payload);
        pkt
    }

    fn run_mock_kwtty_server(send_exit: bool) -> Result<ExecResult> {
        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65536);

        let guest = vsock.clone();
        let driver = std::thread::spawn(move || {
            let mut local_port = 0u32;
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Some(pkt) = guest.driver_recv() {
                    let op = u16::from_le_bytes([pkt[30], pkt[31]]);
                    let src_port = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
                    if op == 1 {
                        // OP_REQUEST -> reply OP_RESPONSE (2)
                        local_port = src_port;
                        guest.driver_send(&make_vsock_pkt(TTY_PORT, local_port, 2, &[]));
                    } else if op == 5 && local_port != 0 {
                        // Received FRAME_OPEN -> send FRAME_OPENED + optional FRAME_EXIT + OP_RST (3)
                        let mut opened = vec![0u8; OPENED_SIZE];
                        opened[0..2].copy_from_slice(&TTY_VERSION.to_le_bytes());
                        opened[6..10].copy_from_slice(&42u32.to_le_bytes());
                        let mut reply = encode_frame(FRAME_OPEN, 0, &opened).unwrap();
                        if send_exit {
                            reply.extend_from_slice(&encode_frame(FRAME_EXIT, 0, &[0, 7]).unwrap());
                        }
                        guest.driver_send(&make_vsock_pkt(TTY_PORT, local_port, 5, &reply));
                        guest.driver_send(&make_vsock_pkt(TTY_PORT, local_port, 3, &[]));
                        return;
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        });

        let mut opts = ExecOptions::new("true", Vec::<String>::new());
        opts.timeout_ms = Some(2_000);
        let res = exec_subprocess(&vsock, &opts);
        let _ = driver.join();
        res
    }

    #[test]
    fn exec_fails_closed_on_eof_before_exit_frame() {
        let err = run_mock_kwtty_server(false).unwrap_err();
        assert!(
            err.to_string().contains("EOF") || err.to_string().contains("read error"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn exec_parses_two_byte_exit_frame() {
        let res = run_mock_kwtty_server(true).unwrap();
        assert_eq!(res.pid, 42);
        assert_eq!(res.exit_code, Some(7));
    }

    #[test]
    fn sanitize_error_strips_control_sequences() {
        assert_eq!(
            sanitize_error_msg(b"err:\x1b[31mbad\x07\n"),
            "err:?[31mbad?\n"
        );
    }
}

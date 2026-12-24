//! Streaming background guest process control over `unkernel`'s `kwtty` binary protocol (vsock port 1022).
//!
//! Enables spawning unmodified Linux binaries inside a node and asserting on live stdout/stderr
//! output with sub-millisecond wakeup (`wait_for_stdout` / `wait_for_stderr`), without polling
//! guest files or sleeping arbitrary intervals.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use unkernel_rs::{Vm, VsockStream};

const TTY_PORT: u32 = 1022;
const TTY_VERSION: u16 = 1;
const TTY_MAX_PAYLOAD: usize = 65535;
const OPENED_SIZE: usize = 14;
const DEFAULT_MAX_CAPTURE_BYTES: usize = 16 << 20;

const FRAME_OPEN: u8 = 1;
const FRAME_DATA: u8 = 2;
const FRAME_EXIT: u8 = 4;
const FRAME_ERROR: u8 = 5;
const FRAME_SIGNAL: u8 = 6;
const FRAME_STDIN_EOF: u8 = 7;
const FRAME_STDERR: u8 = 8;

/// Process exit outcome returned by [`GuestProcess::wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

impl ExitStatus {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && self.signal.is_none()
    }
}

/// Configuration for spawning a streaming process inside a node.
///
/// Build one with [`SpawnOptions::new`] or [`SpawnOptions::shell`] and chain the setters:
///
/// ```
/// use wirebench::SpawnOptions;
///
/// let opts = SpawnOptions::new("cat", ["-"])
///     .cwd("/tmp")
///     .env("RUST_LOG", "debug")
///     .close_stdin(false)
///     .max_capture_bytes(1 << 20);
/// assert!(!opts.close_stdin);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SpawnOptions {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub user: Option<String>,
    pub env: BTreeMap<String, String>,
    /// Per-stream capture ceiling: stdout and stderr each keep their most recent
    /// `max_capture_bytes` bytes (default: 16 MiB).
    pub max_capture_bytes: usize,
    /// Close the guest process's stdin right after spawn (default: `true`). Set `false` to feed
    /// it with [`GuestProcess::write_stdin`] and end it with [`GuestProcess::close_stdin`].
    pub close_stdin: bool,
}

impl SpawnOptions {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            user: Some("root".to_string()),
            env: BTreeMap::new(),
            max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            close_stdin: true,
        }
    }

    pub fn shell(cmd: impl Into<String>) -> Self {
        Self::new("sh", ["-c", &cmd.into()])
    }

    /// Working directory inside the guest.
    pub fn cwd(mut self, dir: impl Into<String>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Guest user to run as (default: `root`).
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// Add one environment variable.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Per-stream capture ceiling in bytes.
    pub fn max_capture_bytes(mut self, bytes: usize) -> Self {
        self.max_capture_bytes = bytes;
        self
    }

    /// Whether to close the guest process's stdin right after spawn.
    pub fn close_stdin(mut self, close: bool) -> Self {
        self.close_stdin = close;
        self
    }
}

#[derive(Default)]
struct BoundedStream {
    buf: Vec<u8>,
    dropped_prefix: u64,
}

impl BoundedStream {
    fn append(&mut self, data: &[u8], cap: usize) {
        if data.is_empty() || cap == 0 {
            return;
        }
        if data.len() >= cap {
            let dropped = (self.buf.len() + data.len() - cap) as u64;
            self.buf.clear();
            self.buf.extend_from_slice(&data[data.len() - cap..]);
            self.dropped_prefix = self.dropped_prefix.saturating_add(dropped);
            return;
        }
        let overflow = (self.buf.len() + data.len()).saturating_sub(cap);
        if overflow > 0 {
            self.buf.drain(..overflow);
            self.dropped_prefix = self.dropped_prefix.saturating_add(overflow as u64);
        }
        self.buf.extend_from_slice(data);
    }

    fn scan_incremental(&self, needle: &[u8], scanned_abs: &mut u64) -> bool {
        if needle.is_empty() {
            *scanned_abs = self.dropped_prefix.saturating_add(self.buf.len() as u64);
            return true;
        }
        let total = self.dropped_prefix.saturating_add(self.buf.len() as u64);
        let rewind = (needle.len().saturating_sub(1)) as u64;
        let start_abs = scanned_abs.saturating_sub(rewind).max(self.dropped_prefix);
        let local_start = (start_abs - self.dropped_prefix) as usize;
        if find_subslice(&self.buf[local_start..], needle).is_some() {
            return true;
        }
        *scanned_abs = total;
        false
    }

    fn to_lossy_string(&self) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Clone, Copy)]
enum StreamKind {
    Stdout,
    Stderr,
}

impl StreamKind {
    fn label(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

struct ProcessState {
    stdout: BoundedStream,
    stderr: BoundedStream,
    exited: bool,
    status: Option<ExitStatus>,
    error: Option<String>,
}

impl ProcessState {
    fn stream(&self, kind: StreamKind) -> &BoundedStream {
        match kind {
            StreamKind::Stdout => &self.stdout,
            StreamKind::Stderr => &self.stderr,
        }
    }

    fn exit_description(&self) -> String {
        if let Some(error) = &self.error {
            format!("kwtty error: {error}")
        } else {
            format!("exit status: {:?}", self.status)
        }
    }
}

fn deadline_after(timeout: Duration) -> Option<Instant> {
    Instant::now().checked_add(timeout)
}

fn decode_exit_payload(payload: &[u8]) -> std::result::Result<ExitStatus, String> {
    if payload.len() < 2 {
        return Err(format!(
            "kwtty truncated EXIT frame ({} bytes)",
            payload.len()
        ));
    }
    match payload[0] {
        0 => Ok(ExitStatus {
            exit_code: Some(payload[1] as i32),
            signal: None,
        }),
        1 => Ok(ExitStatus {
            exit_code: None,
            signal: Some(payload[1] as i32),
        }),
        other => Err(format!("kwtty unknown EXIT tag {other}")),
    }
}

/// Handle to a running background process inside a guest Linux node.
///
/// Automatically kills the guest process on drop if it is still running.
pub struct GuestProcess {
    pid: u32,
    node_name: String,
    program: String,
    stream: VsockStream,
    shared: Arc<(Mutex<ProcessState>, Condvar)>,
    reader: Option<JoinHandle<()>>,
}

impl GuestProcess {
    pub(crate) fn spawn(
        vm: &Vm,
        node_name: impl Into<String>,
        opts: &SpawnOptions,
    ) -> Result<Self> {
        let node_name = node_name.into();
        if opts.program.is_empty() {
            bail!("spawn requires a non-empty program name");
        }
        let open_payload = encode_open_payload(
            &opts.program,
            &opts.args,
            opts.cwd.as_deref(),
            opts.user.as_deref(),
            &opts.env,
        )?;
        let open_frame = encode_frame(FRAME_OPEN, 0, &open_payload)?;
        let deadline = deadline_after(Duration::from_secs(10));
        let stream = vm
            .vsock_connect(TTY_PORT, Duration::from_secs(10))
            .map_err(|e| anyhow!("[{node_name}] kwtty vsock connect failed: {e}"))?;
        stream
            .write_all_deadline(&open_frame, deadline)
            .map_err(|e| anyhow!("[{node_name}] kwtty write OPEN failed: {e}"))?;

        let pid = read_opened(&stream, deadline, &node_name)?;
        // Non-interactive background services and clients get stdin closed immediately.
        if opts.close_stdin {
            let eof = encode_frame(FRAME_STDIN_EOF, 0, &[])?;
            let _ = stream.write_all_deadline(&eof, deadline);
        }
        let max_capture_bytes = opts.max_capture_bytes;

        let shared = Arc::new((
            Mutex::new(ProcessState {
                stdout: BoundedStream::default(),
                stderr: BoundedStream::default(),
                exited: false,
                status: None,
                error: None,
            }),
            Condvar::new(),
        ));

        let reader_stream = stream.clone();
        let reader_shared = Arc::clone(&shared);
        let reader_name = format!("wirebench-proc-{node_name}-{pid}");
        let reader = std::thread::Builder::new()
            .name(reader_name)
            .spawn(move || {
                loop {
                    // Mid-frame deadlines would discard bytes already read on timeout.
                    // Dropping the handle resets the stream and wakes this blocking read.
                    match read_frame(&reader_stream, None) {
                        Ok((ftype, flags, payload)) => {
                            let (lock, cv) = &*reader_shared;
                            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                            match ftype {
                                FRAME_DATA => {
                                    st.stdout.append(&payload, max_capture_bytes);
                                    cv.notify_all();
                                }
                                FRAME_STDERR => {
                                    st.stderr.append(&payload, max_capture_bytes);
                                    cv.notify_all();
                                }
                                FRAME_EXIT => {
                                    match decode_exit_payload(&payload) {
                                        Ok(status) => st.status = Some(status),
                                        Err(err) => st.error = Some(err),
                                    }
                                    st.exited = true;
                                    cv.notify_all();
                                    break;
                                }
                                FRAME_ERROR => {
                                    st.exited = true;
                                    st.error = Some(String::from_utf8_lossy(&payload).into_owned());
                                    cv.notify_all();
                                    break;
                                }
                                _ => {
                                    st.error = Some(if (flags & 1) != 0 {
                                        format!("kwtty unknown critical frame {ftype}")
                                    } else {
                                        format!("kwtty unknown frame {ftype}")
                                    });
                                    if (flags & 1) != 0 {
                                        st.exited = true;
                                        cv.notify_all();
                                        break;
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            let (lock, cv) = &*reader_shared;
                            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                            st.exited = true;
                            st.error = Some(format!("read failed before process exit: {error}"));
                            cv.notify_all();
                            break;
                        }
                    }
                }
            })
            .map_err(|error| {
                stream.reset();
                anyhow!("[{node_name}] start kwtty reader thread: {error}")
            })?;

        Ok(Self {
            pid,
            node_name,
            program: opts.program.clone(),
            stream,
            shared,
            reader: Some(reader),
        })
    }

    /// Guest Linux PID of the spawned process.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Snapshot of captured stdout text so far (bounded to the most recent
    /// [`SpawnOptions::max_capture_bytes`]).
    pub fn stdout(&self) -> String {
        let (lock, _) = &*self.shared;
        let st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.stdout.to_lossy_string()
    }

    /// Snapshot of captured stderr text so far (bounded to the most recent
    /// [`SpawnOptions::max_capture_bytes`]).
    pub fn stderr(&self) -> String {
        let (lock, _) = &*self.shared;
        let st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.stderr.to_lossy_string()
    }

    /// Returns `true` if the guest process has not yet exited.
    pub fn is_running(&self) -> bool {
        let (lock, _) = &*self.shared;
        !lock.lock().unwrap_or_else(|e| e.into_inner()).exited
    }

    /// Wait until `needle` appears in stdout (returns the captured stdout snapshot once matched).
    pub fn wait_for_stdout(&self, needle: &str, timeout: Duration) -> Result<String> {
        self.wait_for_stream_needle(StreamKind::Stdout, needle, timeout)
    }

    /// Wait until `needle` appears in stderr (returns the captured stderr snapshot once matched).
    pub fn wait_for_stderr(&self, needle: &str, timeout: Duration) -> Result<String> {
        self.wait_for_stream_needle(StreamKind::Stderr, needle, timeout)
    }

    fn wait_for_stream_needle(
        &self,
        kind: StreamKind,
        needle: &str,
        timeout: Duration,
    ) -> Result<String> {
        let deadline = deadline_after(timeout);
        let needle_bytes = needle.as_bytes();
        let mut scanned_abs = 0u64;
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if st
                .stream(kind)
                .scan_incremental(needle_bytes, &mut scanned_abs)
            {
                return Ok(st.stream(kind).to_lossy_string());
            }
            if st.exited {
                bail!(
                    "[{}:{}] process ended ({}) before {} matched {:?}\nstdout:\n{}\nstderr:\n{}",
                    self.node_name,
                    self.program,
                    st.exit_description(),
                    kind.label(),
                    needle,
                    st.stdout.to_lossy_string(),
                    st.stderr.to_lossy_string(),
                );
            }
            st = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        bail!(
                            "[{}:{}] timed out after {:?} waiting for {} {:?}\nstdout:\n{}\nstderr:\n{}",
                            self.node_name,
                            self.program,
                            timeout,
                            kind.label(),
                            needle,
                            st.stdout.to_lossy_string(),
                            st.stderr.to_lossy_string(),
                        );
                    }
                    cv.wait_timeout(st, dl.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None => cv.wait(st).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    /// Wait until `predicate(&stdout_text)` returns `true`.
    pub fn wait_for_stdout_match(
        &self,
        mut predicate: impl FnMut(&str) -> bool,
        description: &str,
        timeout: Duration,
    ) -> Result<String> {
        let deadline = deadline_after(timeout);
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let text = String::from_utf8_lossy(&st.stdout.buf);
            if predicate(&text) {
                return Ok(text.into_owned());
            }
            if st.exited {
                bail!(
                    "[{}:{}] process ended ({}) before stdout matched {:?}\nstdout:\n{}\nstderr:\n{}",
                    self.node_name,
                    self.program,
                    st.exit_description(),
                    description,
                    text,
                    st.stderr.to_lossy_string(),
                );
            }
            st = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        bail!(
                            "[{}:{}] timed out after {:?} waiting for stdout {:?}\nstdout:\n{}\nstderr:\n{}",
                            self.node_name,
                            self.program,
                            timeout,
                            description,
                            text,
                            st.stderr.to_lossy_string(),
                        );
                    }
                    cv.wait_timeout(st, dl.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None => cv.wait(st).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    /// Send a POSIX signal name (e.g., `"TERM"`, `"INT"`, `"KILL"`) to the guest process.
    pub fn send_signal(&self, sig: &str) -> Result<()> {
        let frame = encode_frame(FRAME_SIGNAL, 1, sig.as_bytes())?;
        let deadline = deadline_after(Duration::from_secs(2));
        self.stream
            .write_all_deadline(&frame, deadline)
            .map_err(|e| {
                anyhow!(
                    "[{}:{}] send signal {sig} failed: {e}",
                    self.node_name,
                    self.program
                )
            })?;
        Ok(())
    }

    /// Write `data` to the guest process's stdin. Requires
    /// [`SpawnOptions::close_stdin`]`(false)`; a process spawned with stdin closed never reads it.
    pub fn write_stdin(&self, data: &[u8]) -> Result<()> {
        let deadline = deadline_after(Duration::from_secs(10));
        for chunk in data.chunks(TTY_MAX_PAYLOAD) {
            let frame = encode_frame(FRAME_DATA, 0, chunk)?;
            self.stream
                .write_all_deadline(&frame, deadline)
                .map_err(|e| {
                    anyhow!(
                        "[{}:{}] write stdin failed: {e}",
                        self.node_name,
                        self.program
                    )
                })?;
        }
        Ok(())
    }

    /// Signal end-of-file on the guest process's stdin.
    pub fn close_stdin(&self) -> Result<()> {
        let frame = encode_frame(FRAME_STDIN_EOF, 0, &[])?;
        let deadline = deadline_after(Duration::from_secs(2));
        self.stream
            .write_all_deadline(&frame, deadline)
            .map_err(|e| {
                anyhow!(
                    "[{}:{}] close stdin failed: {e}",
                    self.node_name,
                    self.program
                )
            })?;
        Ok(())
    }

    /// Send `SIGKILL` to the guest process.
    pub fn kill(&self) {
        let _ = self.send_signal("KILL");
    }

    /// Wait for the process to exit within `timeout`.
    pub fn wait(&self, timeout: Duration) -> Result<ExitStatus> {
        let deadline = deadline_after(timeout);
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !st.exited {
            st = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        bail!(
                            "[{}:{}] timed out after {:?} waiting for process exit",
                            self.node_name,
                            self.program,
                            timeout
                        );
                    }
                    cv.wait_timeout(st, dl.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None => cv.wait(st).unwrap_or_else(|e| e.into_inner()),
            };
        }
        if let Some(err) = &st.error {
            bail!("[{}:{}] kwtty error: {err}", self.node_name, self.program);
        }
        Ok(st.status.unwrap_or(ExitStatus {
            exit_code: None,
            signal: None,
        }))
    }
}

impl Drop for GuestProcess {
    fn drop(&mut self) {
        if self.is_running() {
            self.kill();
            let _ = self.wait(Duration::from_millis(500));
        }
        self.stream.reset();
        {
            let (lock, cv) = &*self.shared;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.exited = true;
            cv.notify_all();
        }
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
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
        bail!("kwtty option {tag} too large");
    }
    buf.push(tag);
    buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
    buf.extend_from_slice(value);
    Ok(())
}

fn encode_open_payload(
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    user: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&TTY_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // rows
    out.extend_from_slice(&0u16.to_le_bytes()); // cols
    out.extend_from_slice(&0u16.to_le_bytes()); // xpixel
    out.extend_from_slice(&0u16.to_le_bytes()); // ypixel

    for (k, v) in env {
        let kv = format!("{k}={v}");
        push_opt(&mut out, 2, kv.as_bytes())?;
    }
    push_opt(&mut out, 131, program.as_bytes())?;
    for a in args {
        push_opt(&mut out, 131, a.as_bytes())?;
    }
    if let Some(dir) = cwd {
        push_opt(&mut out, 132, dir.as_bytes())?;
    }
    // Enable separated stdout/stderr pipes
    push_opt(&mut out, 133, &[])?;

    let u = user.unwrap_or("");
    let user_tag = if u.is_empty() || u == "root" || u == "0" {
        7
    } else {
        7 | 128
    };
    push_opt(&mut out, user_tag, u.as_bytes())?;
    Ok(out)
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

fn read_opened(stream: &VsockStream, deadline: Option<Instant>, node_name: &str) -> Result<u32> {
    loop {
        let (ftype, flags, payload) = read_frame(stream, deadline)
            .map_err(|e| anyhow!("[{node_name}] kwtty failed reading OPENED: {e}"))?;
        match ftype {
            FRAME_OPEN => {
                if payload.len() < OPENED_SIZE {
                    bail!(
                        "[{node_name}] kwtty short OPENED frame ({} bytes)",
                        payload.len()
                    );
                }
                let ver = u16::from_le_bytes([payload[0], payload[1]]);
                if ver != TTY_VERSION {
                    bail!("[{node_name}] kwtty unsupported version {ver}");
                }
                let pid = u32::from_le_bytes([payload[6], payload[7], payload[8], payload[9]]);
                return Ok(pid);
            }
            FRAME_ERROR => {
                bail!(
                    "[{node_name}] kwtty error: {}",
                    String::from_utf8_lossy(&payload)
                );
            }
            _ => {
                if ftype == FRAME_DATA || ftype == FRAME_EXIT || (flags & 1) != 0 {
                    bail!("[{node_name}] kwtty unexpected frame {ftype} before OPENED");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_frame_enforces_payload_ceiling_and_little_endian_length() {
        let frame = encode_frame(FRAME_DATA, 0, b"hello").unwrap();
        assert_eq!(&frame[..4], &[FRAME_DATA, 0, 5, 0]);
        assert_eq!(&frame[4..], b"hello");

        let max_buf = vec![0xabu8; TTY_MAX_PAYLOAD];
        assert_eq!(
            encode_frame(FRAME_DATA, 1, &max_buf).unwrap().len(),
            4 + TTY_MAX_PAYLOAD
        );
        let over_buf = vec![0u8; TTY_MAX_PAYLOAD + 1];
        assert!(encode_frame(FRAME_DATA, 0, &over_buf).is_err());
    }

    #[test]
    fn encode_open_payload_encodes_root_vs_user_env_cwd_and_stderr_pipe() {
        let mut env = BTreeMap::new();
        env.insert("RUST_LOG".to_string(), "debug".to_string());

        let root_payload = encode_open_payload(
            "/bin/app",
            &["--port".to_string(), "8080".to_string()],
            Some("/tmp"),
            Some("root"),
            &env,
        )
        .unwrap();
        assert_eq!(
            u16::from_le_bytes([root_payload[0], root_payload[1]]),
            TTY_VERSION
        );

        // Walk encoded TLV options after the 10-byte header
        let parse_opts = |buf: &[u8]| -> Vec<(u8, Vec<u8>)> {
            let mut idx = 10;
            let mut opts = Vec::new();
            while idx < buf.len() {
                let tag = buf[idx];
                let len = u16::from_le_bytes([buf[idx + 1], buf[idx + 2]]) as usize;
                opts.push((tag, buf[idx + 3..idx + 3 + len].to_vec()));
                idx += 3 + len;
            }
            assert_eq!(idx, buf.len());
            opts
        };

        let root_opts = parse_opts(&root_payload);
        assert!(root_opts.contains(&(2, b"RUST_LOG=debug".to_vec())));
        assert!(root_opts.contains(&(131, b"/bin/app".to_vec())));
        assert!(root_opts.contains(&(131, b"--port".to_vec())));
        assert!(root_opts.contains(&(131, b"8080".to_vec())));
        assert!(root_opts.contains(&(132, b"/tmp".to_vec())));
        assert!(root_opts.contains(&(133, Vec::new())));
        assert!(root_opts.contains(&(7, b"root".to_vec())));

        let zero_opts = parse_opts(
            &encode_open_payload("/bin/sh", &[], None, Some("0"), &BTreeMap::new()).unwrap(),
        );
        assert!(zero_opts.contains(&(7, b"0".to_vec())));

        let user_opts = parse_opts(
            &encode_open_payload("/bin/sh", &[], None, Some("guest"), &BTreeMap::new()).unwrap(),
        );
        assert!(user_opts.contains(&(7 | 128, b"guest".to_vec())));
    }

    #[test]
    fn exit_status_and_decode_exit_payload_reject_malformed_frames() {
        let ok = decode_exit_payload(&[0, 0]).unwrap();
        assert!(ok.success());
        assert_eq!(ok.exit_code, Some(0));
        assert_eq!(ok.signal, None);

        let fail = decode_exit_payload(&[0, 7]).unwrap();
        assert!(!fail.success());
        assert_eq!(fail.exit_code, Some(7));

        let sig = decode_exit_payload(&[1, 9]).unwrap();
        assert!(!sig.success());
        assert_eq!(sig.signal, Some(9));

        assert!(decode_exit_payload(&[]).is_err());
        assert!(decode_exit_payload(&[0]).is_err());
        assert!(decode_exit_payload(&[2, 0]).is_err());
    }

    #[test]
    fn bounded_stream_incremental_search_handles_split_chunks_and_front_trim() {
        let mut stream = BoundedStream::default();
        let mut scanned = 0u64;

        stream.append(b"0123456789", 16);
        assert!(!stream.scan_incremental(b"READY", &mut scanned));
        assert_eq!(scanned, 10);

        // Push partial match "REA" across front-trim boundary, then "DY!"
        stream.append(b"abcdefREA", 16);
        assert_eq!(stream.buf.len(), 16);
        assert!(stream.dropped_prefix > 0);
        assert!(!stream.scan_incremental(b"READY", &mut scanned));

        stream.append(
            b"DY!
", 16,
        );
        assert!(stream.scan_incremental(b"READY", &mut scanned));
        assert!(stream.to_lossy_string().contains("READY!"));

        // Overflowing Duration::MAX does not panic
        let _ = deadline_after(Duration::MAX);
    }
}

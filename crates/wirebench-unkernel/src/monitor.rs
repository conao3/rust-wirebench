//! Untamperable host-side runtime monitoring, audit event streaming, interactive approval gates
//! (network + 9P filesystem + sensitive credential reads), and whole-VM time-stop pause/resume.

use crate::vmi::{ProcInfo, VmiTracker};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use wasmtime::{Engine, Result};

/// Policy decision recorded in audit logs or returned by an interactive approval handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    AllowAlways,
    DenyOnce,
    DenyAlways,
}

impl ApprovalDecision {
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::AllowOnce | Self::AllowAlways)
    }
}

/// Kind of sandbox operation intercepted for interactive judgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    NetConnect,
    FsWrite,
    FsSensitiveRead,
}

/// Details of an intercepted operation paused awaiting an external Allow/Deny decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub approval_id: u64,
    pub kind: ApprovalKind,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proc: Option<ProcInfo>,
}

/// Structured host-side audit event emitted outside the guest VM (untamperable by guest root).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    #[serde(rename = "proc.exec")]
    ProcExec {
        ts_ms: u64,
        pid: u32,
        ppid: u32,
        comm: String,
    },
    #[serde(rename = "proc.exit")]
    ProcExit { ts_ms: u64, pid: u32, comm: String },
    #[serde(rename = "net.dns")]
    NetDns {
        ts_ms: u64,
        domain: String,
        qtype: u16,
        resolved_ips: Vec<String>,
        decision: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "net.connect")]
    NetConnect {
        ts_ms: u64,
        ip: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        port: u16,
        decision: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "net.tls_sni")]
    NetTlsSni {
        ts_ms: u64,
        ip: String,
        port: u16,
        sni: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "net.tls_decrypted")]
    NetTlsDecrypted {
        ts_ms: u64,
        ip: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        port: u16,
        /// `"vmi"` (zero-touch SharedMemory key extraction) or `"mitm"` (host TLS proxy).
        method: String,
        /// `"tx"` (guest -> remote) or `"rx"` (remote -> guest).
        direction: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        http_summary: Option<String>,
        preview: String,
        bytes: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "net.http")]
    NetHttp {
        ts_ms: u64,
        ip: String,
        port: u16,
        method: String,
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "net.close")]
    NetClose {
        ts_ms: u64,
        ip: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        port: u16,
        bytes_tx: u64,
        bytes_rx: u64,
        duration_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "fs.op")]
    FsOp {
        ts_ms: u64,
        mount: String,
        op: String,
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        target_path: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bytes: Option<usize>,
        sensitive: bool,
        decision: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "vm.paused")]
    VmPaused { ts_ms: u64, reason: String },
    #[serde(rename = "vm.resumed")]
    VmResumed { ts_ms: u64, paused_ms: u64 },
    #[serde(rename = "approval.required")]
    ApprovalRequired {
        ts_ms: u64,
        approval_id: u64,
        kind: ApprovalKind,
        target: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        proc: Option<ProcInfo>,
    },
    #[serde(rename = "approval.resolved")]
    ApprovalResolved {
        ts_ms: u64,
        approval_id: u64,
        kind: ApprovalKind,
        target: String,
        decision: ApprovalDecision,
    },
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Sink callback receiving real-time structured [`AuditEvent`]s from the VM host.
pub type AuditCallback = Arc<dyn Fn(AuditEvent) + Send + Sync>;

/// Synchronous approval callback (used for interactive CLI prompts or custom Rust policies).
pub type ApprovalCallback = Arc<dyn Fn(&ApprovalRequest) -> ApprovalDecision + Send + Sync>;

/// Monitoring, interactive approval, and freeze-on-ask configuration for [`crate::VmConfig`].
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorConfig {
    /// Emit audit events to this callback (in addition to `audit_file` if set).
    #[serde(skip)]
    pub audit_callback: Option<AuditCallback>,
    /// Optional pre-opened JSONL audit log file (opened before Landlock).
    #[serde(skip)]
    pub audit_file: Option<Arc<Mutex<File>>>,
    /// Emit audit events even when no approval gates are enabled.
    pub audit_enabled: bool,
    /// Require approval before opening outbound TCP connections (after static LAN/allowlist checks).
    pub ask_net: bool,
    /// Require approval before mutating files on mounted 9P directories (`create`, `write`, `unlink`, `rename`, `mkdir`).
    pub ask_fs_write: bool,
    /// Require approval before opening sensitive credential-like paths (`.env`, `.npmrc`, `.ssh`, `.aws`, etc.) on mounted 9P dirs.
    pub ask_sensitive_read: bool,
    /// Automatically freeze the entire guest Linux VM while waiting on an interactive approval decision.
    pub freeze_on_ask: bool,
    /// Optional synchronous callback for resolving approvals; when `None`, approvals wait on
    /// [`crate::Vm::resolve_approval`] (used by NDJSON `serve` mode and async controllers).
    #[serde(skip)]
    pub approval_callback: Option<ApprovalCallback>,
}

impl std::fmt::Debug for MonitorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonitorConfig")
            .field("audit_callback", &self.audit_callback.is_some())
            .field("audit_file", &self.audit_file.is_some())
            .field("audit_enabled", &self.audit_enabled)
            .field("ask_net", &self.ask_net)
            .field("ask_fs_write", &self.ask_fs_write)
            .field("ask_sensitive_read", &self.ask_sensitive_read)
            .field("freeze_on_ask", &self.freeze_on_ask)
            .field("approval_callback", &self.approval_callback.is_some())
            .finish()
    }
}

/// Open/create a JSONL audit log file (call BEFORE Landlock so writes continue working inside sandbox).
pub fn open_audit_file(path: &Path) -> Result<Arc<Mutex<File>>> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    Ok(Arc::new(Mutex::new(f)))
}

/// Whole-VM time-stop controller backed by Wasmtime `epoch_interruption` and paused guest clock accounting.
pub struct PauseController {
    engine: Engine,
    paused: AtomicBool,
    aborted: AtomicBool,
    paused_total_ns: AtomicU64,
    inner: Mutex<PauseInner>,
    cv: Condvar,
}

struct PauseInner {
    depth: usize,
    paused_since: Option<Instant>,
}

impl PauseController {
    pub fn new(engine: Engine) -> Arc<Self> {
        Arc::new(Self {
            engine,
            paused: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            paused_total_ns: AtomicU64::new(0),
            inner: Mutex::new(PauseInner {
                depth: 0,
                paused_since: None,
            }),
            cv: Condvar::new(),
        })
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// Increment pause refcount and interrupt all running Wasmtime kthreads immediately.
    /// Returns `true` if this call transitioned the VM from running -> paused.
    pub fn pause(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        if self.aborted.load(Ordering::SeqCst) {
            return false;
        }
        g.depth += 1;
        if g.depth == 1 {
            g.paused_since = Some(Instant::now());
            self.paused.store(true, Ordering::Release);
            drop(g);
            self.engine.increment_epoch();
            true
        } else {
            false
        }
    }

    /// Decrement pause refcount; resumes the VM when count reaches 0.
    /// Returns `Some(paused_ms)` if this call transitioned paused -> running.
    pub fn resume(&self) -> Option<u64> {
        let mut g = self.inner.lock().unwrap();
        if g.depth == 0 || self.aborted.load(Ordering::SeqCst) {
            return None;
        }
        g.depth -= 1;
        if g.depth == 0 {
            let elapsed = g
                .paused_since
                .take()
                .map(|t| t.elapsed())
                .unwrap_or_default();
            self.paused_total_ns
                .fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
            self.paused.store(false, Ordering::Release);
            self.cv.notify_all();
            Some(elapsed.as_millis() as u64)
        } else {
            None
        }
    }

    /// Total nanoseconds the VM has spent frozen (including any currently active freeze).
    pub fn paused_ns(&self) -> u64 {
        let base = self.paused_total_ns.load(Ordering::Relaxed);
        if self.paused.load(Ordering::Acquire) {
            let g = self.inner.lock().unwrap();
            let extra = g
                .paused_since
                .map(|t| t.elapsed().as_nanos() as u64)
                .unwrap_or(0);
            base.saturating_add(extra)
        } else {
            base
        }
    }

    /// Block the calling kthread while the VM is frozen. Returns `false` if aborted/exited.
    pub fn wait_if_paused(&self) -> bool {
        if !self.paused.load(Ordering::Acquire) {
            return !self.aborted.load(Ordering::SeqCst);
        }
        let mut g = self.inner.lock().unwrap();
        while g.depth > 0 && !self.aborted.load(Ordering::SeqCst) {
            g = self.cv.wait(g).unwrap();
        }
        !self.aborted.load(Ordering::SeqCst)
    }

    /// Permanently unblock all paused kthreads during VM shutdown/timeout.
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        let mut g = self.inner.lock().unwrap();
        g.depth = 0;
        g.paused_since = None;
        self.paused.store(false, Ordering::Release);
        self.cv.notify_all();
    }
}

/// Shared host monitor coordinating audit logging, remembered rules, pending approval gates,
/// and optional whole-VM freeze-on-ask.
pub struct Monitor {
    cfg: MonitorConfig,
    pause: Arc<PauseController>,
    vmi: OnceLock<Arc<VmiTracker>>,
    next_approval_id: AtomicU64,
    closed: AtomicBool,
    rules: Mutex<PolicyCache>,
    pending: Mutex<HashMap<u64, PendingApproval>>,
}

#[derive(Default)]
struct PolicyCache {
    allowed: HashSet<(ApprovalKind, String)>,
    denied: HashSet<(ApprovalKind, String)>,
    in_flight: HashMap<(ApprovalKind, String), Arc<InFlightApproval>>,
}

struct InFlightApproval {
    state: Mutex<InFlightState>,
    cv: Condvar,
}

struct InFlightState {
    done: bool,
    decision: Option<ApprovalDecision>,
}

struct PauseGuard<'a> {
    monitor: &'a Monitor,
    active: bool,
}

impl<'a> PauseGuard<'a> {
    fn enter(monitor: &'a Monitor, reason: String) -> Self {
        if monitor.cfg.freeze_on_ask {
            monitor.pause_vm(reason);
            Self {
                monitor,
                active: true,
            }
        } else {
            Self {
                monitor,
                active: false,
            }
        }
    }

    fn release(mut self) {
        if self.active {
            self.active = false;
            self.monitor.resume_vm();
        }
    }
}

impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.monitor.resume_vm();
        }
    }
}

struct InFlightGuard<'a> {
    monitor: &'a Monitor,
    key: Option<(ApprovalKind, String)>,
    slot: Arc<InFlightApproval>,
}

impl<'a> InFlightGuard<'a> {
    fn complete(mut self, decision: ApprovalDecision) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut rules = self.monitor.rules.lock().unwrap_or_else(|e| e.into_inner());
        match decision {
            ApprovalDecision::AllowAlways => {
                rules.allowed.insert(key.clone());
            }
            ApprovalDecision::DenyAlways => {
                rules.denied.insert(key.clone());
            }
            ApprovalDecision::AllowOnce | ApprovalDecision::DenyOnce => {}
        }
        rules.in_flight.remove(&key);
        let mut st = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        st.done = true;
        st.decision = Some(decision);
        self.slot.cv.notify_all();
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut rules = self.monitor.rules.lock().unwrap_or_else(|e| e.into_inner());
            rules.in_flight.remove(&key);
            let mut st = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
            st.done = true;
            st.decision = None;
            self.slot.cv.notify_all();
        }
    }
}

struct PendingGuard<'a> {
    monitor: &'a Monitor,
    id: Option<u64>,
}

impl<'a> PendingGuard<'a> {
    fn disarm(&mut self) {
        self.id = None;
    }
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.monitor
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        }
    }
}

struct PendingApproval {
    req: ApprovalRequest,
    tx: mpsc::SyncSender<ApprovalDecision>,
}

impl Monitor {
    pub fn new(cfg: MonitorConfig, pause: Arc<PauseController>) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            pause,
            vmi: OnceLock::new(),
            next_approval_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            rules: Mutex::new(PolicyCache::default()),
            pending: Mutex::new(HashMap::new()),
        })
    }

    pub fn attach_vmi(&self, vmi: Arc<VmiTracker>) {
        let _ = self.vmi.set(vmi);
    }

    pub fn p9_proc(&self) -> Option<ProcInfo> {
        self.vmi.get().and_then(|v| v.last_p9_proc())
    }

    pub fn net_proc(&self) -> Option<ProcInfo> {
        self.vmi.get().and_then(|v| v.last_net_proc())
    }

    pub fn is_active(&self) -> bool {
        self.cfg.audit_enabled
            || self.cfg.audit_callback.is_some()
            || self.cfg.audit_file.is_some()
            || self.cfg.ask_net
            || self.cfg.ask_fs_write
            || self.cfg.ask_sensitive_read
    }

    pub fn ask_net(&self) -> bool {
        self.cfg.ask_net
    }

    pub fn ask_fs_write(&self) -> bool {
        self.cfg.ask_fs_write
    }

    pub fn ask_sensitive_read(&self) -> bool {
        self.cfg.ask_sensitive_read
    }

    pub fn pause_controller(&self) -> &Arc<PauseController> {
        &self.pause
    }

    pub fn emit(&self, ev: AuditEvent) {
        if let Some(f) = &self.cfg.audit_file
            && let Ok(line) = serde_json::to_string(&ev)
            && let Ok(mut guard) = f.lock()
        {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
        if let Some(cb) = &self.cfg.audit_callback {
            cb(ev);
        }
    }

    /// Pause the VM explicitly and emit `vm.paused`.
    pub fn pause_vm(&self, reason: impl Into<String>) -> bool {
        let changed = self.pause.pause();
        if changed {
            self.emit(AuditEvent::VmPaused {
                ts_ms: now_unix_ms(),
                reason: reason.into(),
            });
        }
        changed
    }

    /// Resume the VM explicitly and emit `vm.resumed`.
    pub fn resume_vm(&self) -> Option<u64> {
        let ms = self.pause.resume();
        if let Some(paused_ms) = ms {
            self.emit(AuditEvent::VmResumed {
                ts_ms: now_unix_ms(),
                paused_ms,
            });
        }
        ms
    }

    /// Request an external decision for an intercepted operation.
    /// Checks cached `AllowAlways` / `DenyAlways` rules first; if unknown, holds the calling
    /// host driver thread (and optionally freezes the entire guest VM if `freeze_on_ask`) until
    /// resolved via `approval_callback` or [`Self::resolve_approval`].
    pub fn request_approval(
        &self,
        kind: ApprovalKind,
        remember_key: &str,
        target: String,
        detail: Option<String>,
    ) -> ApprovalDecision {
        if self.closed.load(Ordering::SeqCst) {
            return ApprovalDecision::DenyOnce;
        }
        let cache_key = (kind, remember_key.to_string());
        // Coalesce concurrent requests for the same `(kind, remember_key)` so identical
        // multi-vCPU operations share one prompt/pause and immediately reuse `Always` decisions.
        let slot = loop {
            if self.closed.load(Ordering::SeqCst) {
                return ApprovalDecision::DenyOnce;
            }
            let existing = {
                let mut rules = self.rules.lock().unwrap_or_else(|e| e.into_inner());
                if rules.allowed.contains(&cache_key) {
                    return ApprovalDecision::AllowAlways;
                }
                if rules.denied.contains(&cache_key) {
                    return ApprovalDecision::DenyAlways;
                }
                if let Some(in_flight) = rules.in_flight.get(&cache_key) {
                    Some(Arc::clone(in_flight))
                } else {
                    let slot = Arc::new(InFlightApproval {
                        state: Mutex::new(InFlightState {
                            done: false,
                            decision: None,
                        }),
                        cv: Condvar::new(),
                    });
                    rules.in_flight.insert(cache_key.clone(), Arc::clone(&slot));
                    break slot;
                }
            };
            if let Some(in_flight) = existing {
                let mut st = in_flight.state.lock().unwrap_or_else(|e| e.into_inner());
                while !st.done && !self.closed.load(Ordering::SeqCst) {
                    st = in_flight.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                if self.closed.load(Ordering::SeqCst) {
                    return ApprovalDecision::DenyOnce;
                }
                if let Some(d @ (ApprovalDecision::AllowAlways | ApprovalDecision::DenyAlways)) =
                    st.decision
                {
                    return d;
                }
            }
        };

        let in_flight_guard = InFlightGuard {
            monitor: self,
            key: Some(cache_key),
            slot,
        };

        let id = self.next_approval_id.fetch_add(1, Ordering::SeqCst);
        let proc_info = match kind {
            ApprovalKind::NetConnect => self.net_proc(),
            ApprovalKind::FsWrite | ApprovalKind::FsSensitiveRead => self.p9_proc(),
        };
        let req = ApprovalRequest {
            approval_id: id,
            kind,
            target: target.clone(),
            detail: detail.clone(),
            proc: proc_info.clone(),
        };

        // RAII pause guard guarantees a panicking callback cannot leave the VM frozen.
        let pause_guard = PauseGuard::enter(self, format!("approval #{id}: {target}"));

        let announce = || {
            self.emit(AuditEvent::ApprovalRequired {
                ts_ms: now_unix_ms(),
                approval_id: id,
                kind,
                target: target.clone(),
                detail,
                proc: proc_info,
            });
        };

        let decision = if let Some(cb) = &self.cfg.approval_callback {
            announce();
            cb(&req)
        } else {
            let (tx, rx) = mpsc::sync_channel(1);
            {
                let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if self.closed.load(Ordering::SeqCst) {
                    drop(map);
                    return ApprovalDecision::DenyOnce;
                }
                map.insert(id, PendingApproval { req, tx });
            }
            let mut pending_guard = PendingGuard {
                monitor: self,
                id: Some(id),
            };
            // A controller may answer synchronously from its audit callback.
            announce();
            let d = rx.recv().unwrap_or(ApprovalDecision::DenyOnce);
            pending_guard.disarm();
            d
        };

        in_flight_guard.complete(decision);

        self.emit(AuditEvent::ApprovalResolved {
            ts_ms: now_unix_ms(),
            approval_id: id,
            kind,
            target,
            decision,
        });

        pause_guard.release();
        decision
    }

    /// Resolve a pending approval by `approval_id` (returns `false` if not found).
    pub fn resolve_approval(&self, approval_id: u64, decision: ApprovalDecision) -> bool {
        let entry = self.pending.lock().unwrap().remove(&approval_id);
        match entry {
            Some(p) => {
                let _ = p.tx.send(decision);
                true
            }
            None => false,
        }
    }

    /// Snapshot currently pending approval requests.
    pub fn pending_approvals(&self) -> Vec<ApprovalRequest> {
        self.pending
            .lock()
            .unwrap()
            .values()
            .map(|p| p.req.clone())
            .collect()
    }

    /// Unblock all pending approvals and pauses during VM shutdown.
    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let drained: Vec<PendingApproval> = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, p)| p)
            .collect();
        for p in drained {
            let _ = p.tx.send(ApprovalDecision::DenyOnce);
        }
        let in_flight: Vec<Arc<InFlightApproval>> = self
            .rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
            .drain()
            .map(|(_, slot)| slot)
            .collect();
        for slot in in_flight {
            let mut st = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            st.done = true;
            slot.cv.notify_all();
        }
        self.pause.abort();
    }
}

/// Interactive terminal prompt callback for CLI `--ask-*` usage (reads from `/dev/tty` pre-opened
/// before Landlock on Unix, or `CONIN$`/`CONOUT$` on Windows, falling back to deny if non-interactive).
pub fn terminal_approval_callback() -> ApprovalCallback {
    #[cfg(unix)]
    let tty_handles: Option<Arc<Mutex<(File, File)>>> = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()
        .and_then(|f| f.try_clone().ok().map(|w| Arc::new(Mutex::new((f, w)))));

    #[cfg(windows)]
    let tty_handles: Option<Arc<Mutex<(File, File)>>> = OpenOptions::new()
        .read(true)
        .open("CONIN$")
        .ok()
        .and_then(|r| {
            OpenOptions::new()
                .write(true)
                .open("CONOUT$")
                .ok()
                .map(|w| Arc::new(Mutex::new((r, w))))
        });

    #[cfg(not(any(unix, windows)))]
    let tty_handles: Option<Arc<Mutex<(File, File)>>> = None;

    Arc::new(move |req: &ApprovalRequest| {
        let Some(tty) = &tty_handles else {
            eprintln!(
                "[unkernel-rs] approval #{} ({:?} {}): no interactive console available -> DENY",
                req.approval_id, req.kind, req.target
            );
            return ApprovalDecision::DenyOnce;
        };
        let mut guard = tty.lock().unwrap();
        let (ref mut rd, ref mut wr) = *guard;
        let detail = req
            .detail
            .as_deref()
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        let proc_tag = req
            .proc
            .as_ref()
            .map(|p| format!(" [proc={} pid={}]", p.comm, p.pid))
            .unwrap_or_default();
        let _ = write!(
            wr,
            "\n[SANDBOX APPROVAL #{}] {:?}: {}{}{}\n  [a]llow once / [A]llow always / [d]eny once / [D]eny always > ",
            req.approval_id, req.kind, req.target, detail, proc_tag
        );
        let _ = wr.flush();

        let mut reader = std::io::BufReader::new(rd);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return ApprovalDecision::DenyOnce;
        }
        match line.trim() {
            "a" | "y" | "allow" => ApprovalDecision::AllowOnce,
            "A" | "Y" | "always" => ApprovalDecision::AllowAlways,
            "D" | "never" => ApprovalDecision::DenyAlways,
            _ => ApprovalDecision::DenyOnce,
        }
    })
}

/// Heuristic detector for credential/secret paths commonly targeted by supply-chain malware
/// (e.g. `.env`, `.npmrc`, AWS/GitHub/SSH/Kube/Docker/Terraform/PG credentials and keystores).
pub fn is_sensitive_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let components: Vec<&str> = lower.split('/').filter(|c| !c.is_empty()).collect();

    let matches_sensitive_name = |name: &str| -> bool {
        name == ".env"
            || name.starts_with(".env.")
            || name == ".npmrc"
            || name == ".netrc"
            || name == ".pypirc"
            || name == ".git-credentials"
            || name == ".pgpass"
            || name == ".claude.json"
            || name == "kubeconfig"
            || name.starts_with("kubeconfig.")
            || name.ends_with(".kubeconfig")
            || name.ends_with("_kubeconfig")
            || name.ends_with("-kubeconfig")
            || name == "credentials"
            || name == "credentials.json"
            || name == "id_rsa"
            || name == "id_ed25519"
            || name == "id_ecdsa"
            || name == "id_dsa"
            || name == "terraform.tfstate"
            || name.starts_with("terraform.tfstate.")
            || name.ends_with(".tfstate")
            || name.ends_with(".tfvars")
            || name.ends_with(".tfvars.json")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.ends_with(".p12")
            || name.ends_with(".pfx")
            || name.ends_with(".kdbx")
            || name.ends_with(".age")
    };

    if let Some(&leaf) = components.last() {
        let trimmed = leaf.trim_end_matches([' ', '.']);
        if matches_sensitive_name(leaf) || (!trimmed.is_empty() && matches_sensitive_name(trimmed))
        {
            return true;
        }
    }

    if components.iter().any(|c| {
        matches!(
            c.trim_end_matches([' ', '.']),
            ".ssh" | ".aws" | ".gnupg" | ".kube"
        )
    }) {
        return true;
    }

    if components.windows(2).any(|pair| {
        let a = pair[0].trim_end_matches([' ', '.']);
        let b = pair[1].trim_end_matches([' ', '.']);
        (a == ".config" && b == "gh") || (a == ".docker" && b == "config.json")
    }) {
        return true;
    }

    lower.contains("secret") || lower.contains("token")
}

/// Extract the TLS Server Name Indication (SNI) hostname from an outbound TLS `ClientHello`
/// record (RFC 5246 / RFC 8446). Returns `None` if `data` is not a TLS ClientHello with SNI.
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: content_type=0x16 (Handshake), version=0x03 0x00..0x04, length (u16)
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = data.len().min(5 + rec_len);
    if end < 43 {
        return None;
    }
    // Handshake header: msg_type=0x01 (ClientHello), 3-byte length
    if data[5] != 0x01 {
        return None;
    }
    let mut p = 9usize; // skip record(5) + handshake_hdr(4)
    p += 2 + 32; // client_version(2) + random(32)
    if p >= end {
        return None;
    }
    let sid_len = data[p] as usize;
    p += 1 + sid_len;
    if p + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
    p += 2 + cs_len;
    if p + 1 > end {
        return None;
    }
    let comp_len = data[p] as usize;
    p += 1 + comp_len;
    if p + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    let ext_end = end.min(p + ext_total);

    while p + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[p], data[p + 1]]);
        let ext_len = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
        p += 4;
        if p + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name_list: list_len(2), name_type(1)==0 (host_name), name_len(2), bytes
            let mut ep = p + 2;
            let list_end = p + ext_len;
            while ep + 3 <= list_end {
                let name_type = data[ep];
                let name_len = u16::from_be_bytes([data[ep + 1], data[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    return std::str::from_utf8(&data[ep..ep + name_len])
                        .ok()
                        .map(|s| s.to_string());
                }
                ep += name_len;
            }
        }
        p += ext_len;
    }
    None
}

/// Extract HTTP/1.x `(method, path, Host)` from the beginning of a cleartext outbound TCP stream.
pub fn extract_http_request(data: &[u8]) -> Option<(String, String, Option<String>)> {
    let head = std::str::from_utf8(&data[..data.len().min(2048)]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "CONNECT"
    ) {
        return None;
    }
    let path = parts.next()?;
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    let mut host = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("host")
        {
            host = Some(v.trim().to_string());
            break;
        }
    }
    Some((method.to_string(), path.to_string(), host))
}

pub fn format_net_target(domain: Option<&str>, ip: Ipv4Addr, port: u16) -> (String, String) {
    match domain {
        Some(d) => {
            let norm = d.trim_end_matches('.').to_ascii_lowercase();
            let target = format!("{norm}:{port}");
            (target.clone(), target)
        }
        None => {
            let target = format!("{ip}:{port}");
            (target.clone(), target)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_releases_only_its_own_pause() {
        let cfg = MonitorConfig {
            freeze_on_ask: true,
            approval_callback: Some(Arc::new(|_| ApprovalDecision::DenyOnce)),
            ..MonitorConfig::default()
        };
        let monitor = Monitor::new(cfg, PauseController::new(Engine::default()));
        assert!(monitor.pause_vm("host request"));
        let decision = monitor.request_approval(ApprovalKind::FsWrite, "note", "note".into(), None);
        assert_eq!(decision, ApprovalDecision::DenyOnce);
        assert!(monitor.pause.is_paused());
        assert!(monitor.resume_vm().is_some());
        assert!(!monitor.pause.is_paused());
    }

    #[test]
    fn controller_can_answer_as_soon_as_approval_is_announced() {
        let controller = Arc::new(OnceLock::<std::sync::Weak<Monitor>>::new());
        let responder = Arc::clone(&controller);
        let cfg = MonitorConfig {
            freeze_on_ask: true,
            audit_callback: Some(Arc::new(move |event| {
                if let AuditEvent::ApprovalRequired { approval_id, .. } = event {
                    let monitor = responder.get().unwrap().upgrade().unwrap();
                    assert!(monitor.resolve_approval(approval_id, ApprovalDecision::AllowOnce));
                }
            })),
            ..MonitorConfig::default()
        };
        let monitor = Monitor::new(cfg, PauseController::new(Engine::default()));
        controller.set(Arc::downgrade(&monitor)).unwrap();
        let decision = monitor.request_approval(ApprovalKind::FsWrite, "note", "note".into(), None);
        assert_eq!(decision, ApprovalDecision::AllowOnce);
        assert!(monitor.pending_approvals().is_empty());
        assert!(!monitor.pause.is_paused());
    }

    #[test]
    fn sensitive_path_detection_catches_supply_chain_targets() {
        assert!(is_sensitive_path(".env"));
        assert!(is_sensitive_path("app/.env.production"));
        assert!(is_sensitive_path(".npmrc"));
        assert!(is_sensitive_path(".ssh/id_ed25519"));
        assert!(is_sensitive_path(".aws/credentials"));
        assert!(is_sensitive_path("certs/private.pem"));
        assert!(is_sensitive_path("config/github_token.txt"));
        assert!(is_sensitive_path(".docker/config.json"));
        assert!(is_sensitive_path("home/user/.docker/config.json"));
        assert!(is_sensitive_path("kubeconfig"));
        assert!(is_sensitive_path("k8s/prod.kubeconfig"));
        assert!(is_sensitive_path("infra/prod.tfvars"));
        assert!(is_sensitive_path("infra/terraform.tfstate"));
        assert!(is_sensitive_path("infra/terraform.tfstate.backup"));
        assert!(is_sensitive_path(".pgpass"));
        assert!(is_sensitive_path("/home/user/.claude.json"));
        assert!(is_sensitive_path("vault/passwords.kdbx"));
        assert!(is_sensitive_path("keys/backup.age"));
        assert!(is_sensitive_path(".ssh"));
        assert!(is_sensitive_path("/workspace/.kube"));
        assert!(is_sensitive_path("/workspace/.aws"));
        assert!(is_sensitive_path("/workspace/.gnupg"));
        assert!(!is_sensitive_path("src/main.rs"));
        assert!(!is_sensitive_path("package.json"));
        assert!(!is_sensitive_path("README.md"));
        assert!(!is_sensitive_path("Dockerfile"));
    }

    #[test]
    fn approval_pause_guard_resumes_when_callback_panics() {
        let cfg = MonitorConfig {
            freeze_on_ask: true,
            approval_callback: Some(Arc::new(|_| panic!("simulated callback failure"))),
            ..MonitorConfig::default()
        };
        let monitor = Monitor::new(cfg, PauseController::new(Engine::default()));
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            monitor.request_approval(
                ApprovalKind::NetConnect,
                "example.com:443",
                "example.com:443".into(),
                None,
            );
        }));
        assert!(res.is_err());
        assert!(
            !monitor.pause.is_paused(),
            "VM must not remain paused after a panicking approval callback"
        );
    }

    #[test]
    fn concurrent_identical_approvals_coalesce_and_release_pause() {
        use std::sync::atomic::AtomicUsize;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let entered_cb = Arc::clone(&entered);
        let release_cb = Arc::clone(&release);

        let cfg = MonitorConfig {
            freeze_on_ask: true,
            approval_callback: Some(Arc::new(move |_| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                entered_cb.wait();
                release_cb.wait();
                ApprovalDecision::AllowAlways
            })),
            ..MonitorConfig::default()
        };
        let monitor = Monitor::new(cfg, PauseController::new(Engine::default()));

        let m1 = Arc::clone(&monitor);
        let t1 = std::thread::spawn(move || {
            m1.request_approval(
                ApprovalKind::NetConnect,
                "cdn.example:443",
                "cdn.example:443".into(),
                None,
            )
        });
        entered.wait();
        assert!(monitor.pause.is_paused());

        let m2 = Arc::clone(&monitor);
        let t2 = std::thread::spawn(move || {
            m2.request_approval(
                ApprovalKind::NetConnect,
                "cdn.example:443",
                "cdn.example:443".into(),
                None,
            )
        });
        // Give follower a moment to park on the coalesced slot.
        std::thread::sleep(std::time::Duration::from_millis(20));
        release.wait();

        assert_eq!(t1.join().unwrap(), ApprovalDecision::AllowAlways);
        assert_eq!(t2.join().unwrap(), ApprovalDecision::AllowAlways);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!monitor.pause.is_paused());
    }

    #[test]
    fn net_target_binds_remember_key_to_authority_and_port() {
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        assert_eq!(
            format_net_target(Some("Example.COM."), ip, 443),
            ("example.com:443".into(), "example.com:443".into())
        );
        assert_eq!(
            format_net_target(Some("example.com"), ip, 80),
            ("example.com:80".into(), "example.com:80".into())
        );
        assert_eq!(
            format_net_target(None, ip, 443),
            ("93.184.216.34:443".into(), "93.184.216.34:443".into())
        );
    }

    #[test]
    fn extracts_tls_sni_from_client_hello() {
        // Minimal synthetic TLS 1.2 ClientHello containing SNI "evil.example.com"
        let host = b"evil.example.com";
        let mut sni_ext = Vec::new();
        let entry_len = 1 + 2 + host.len();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext type
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // compression len
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(extract_tls_sni(&rec).as_deref(), Some("evil.example.com"));
        assert_eq!(extract_tls_sni(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn extracts_http_method_path_and_host() {
        let req =
            b"POST /exfil?a=1 HTTP/1.1\r\nHost: webhook.site\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(
            extract_http_request(req),
            Some((
                "POST".to_string(),
                "/exfil?a=1".to_string(),
                Some("webhook.site".to_string())
            ))
        );
        assert_eq!(extract_http_request(b"\x16\x03\x01binary"), None);
    }
}

//! Zero-dependency Model Context Protocol (MCP) server over stdio (JSON-RPC 2.0).
//!
//! Exposes a sandboxed Linux 7.x micro-VM to MCP clients (Claude Desktop, Claude Code,
//! Cursor, Antigravity, OpenCode, `nono-agent`) with Copy-on-Write workspace diff/commit,
//! counterfactual `snapshot` -> `branch_exec`, and Level-3 VMI process/audit inspection.
//!
//! The VM is booted lazily on the first tool call so MCP `initialize` and `tools/list`
//! respond in <5 ms without blocking client startup.

use crate::host::{Vm, VmConfig, VmSnapshot};
use crate::kwtty::ExecOptions;
use crate::monitor::AuditEvent;
use cap_tempfile::cap_std::fs::{Dir, OpenOptions};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use wasmtime::{Result, bail, format_err};

const MAX_AUDIT_RING: usize = 200;
const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MCP_TIMEOUT_MS: u64 = 300_000;
const MAX_MCP_SNAPSHOTS: usize = 64;
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if !oversized && buf.len() + take <= max_bytes {
                buf.extend_from_slice(&chunk[..take]);
            } else {
                oversized = true;
            }
            reader.consume(take);
            break;
        }
        let len = chunk.len();
        if !oversized && buf.len() + len <= max_bytes {
            buf.extend_from_slice(chunk);
        } else {
            oversized = true;
            buf.clear();
        }
        reader.consume(len);
    }
    if oversized {
        return Ok(BoundedLine::TooLong);
    }
    let line = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(BoundedLine::Line(line))
}

fn clamp_timeout_ms(ms: u64) -> u64 {
    ms.clamp(1, MAX_MCP_TIMEOUT_MS)
}

struct SnapshotStore {
    path: PathBuf,
    dir: Dir,
}

impl SnapshotStore {
    fn open(path: &Path) -> Result<Self> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(path)?;
        let path = path.canonicalize()?;
        let dir = Dir::open_ambient_dir(&path, cap_tempfile::ambient_authority())?;
        Ok(Self { path, dir })
    }

    fn filename(name: &str) -> Result<&str> {
        let stem = name.strip_suffix(".uksnap").unwrap_or("");
        let device = stem.split('.').next().unwrap_or("").to_ascii_uppercase();
        if stem.is_empty()
            || name.len() > 200
            || !stem.as_bytes()[0].is_ascii_alphanumeric()
            || !stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || matches!(device.as_str(), "CON" | "NUL" | "AUX" | "PRN")
            || (device.len() == 4
                && device.as_bytes()[3].is_ascii_digit()
                && (device.starts_with("COM") || device.starts_with("LPT")))
        {
            bail!("expected a .uksnap filename within the MCP snapshot directory");
        }
        Ok(name)
    }

    fn save(&self, name: &str, snap: &VmSnapshot) -> Result<u64> {
        let name = Self::filename(name)?;
        let stage = cap_tempfile::tempdir_in(&self.dir)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        cap_tempfile::cap_std::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = stage.open_with("archive", &options)?;
        snap.write_archive(&mut file)?;
        let bytes = file.metadata()?.len();
        drop(file);
        // A hard link publishes a complete archive and fails atomically on collision.
        stage.hard_link("archive", &self.dir, name)?;
        Ok(bytes)
    }

    fn load(&self, name: &str) -> Result<VmSnapshot> {
        let name = Self::filename(name)?;
        if !self.dir.symlink_metadata(name)?.is_file() {
            bail!("expected a regular snapshot file");
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        cap_tempfile::cap_std::fs::OpenOptionsExt::custom_flags(
            &mut options,
            libc::O_NONBLOCK | libc::O_NOFOLLOW,
        );
        let file = self.dir.open_with(name, &options)?;
        if !file.metadata()?.is_file() {
            bail!("expected a regular snapshot file");
        }
        VmSnapshot::read_archive(file.into_std())
    }
}

struct McpState {
    base_cfg: VmConfig,
    vm: Option<Vm>,
    snapshots: HashMap<String, VmSnapshot>,
    store: SnapshotStore,
    audit_ring: Arc<Mutex<VecDeque<Value>>>,
}

impl McpState {
    fn new(mut cfg: VmConfig, store: SnapshotStore) -> Self {
        let audit_ring = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_AUDIT_RING)));
        let ring_cb = audit_ring.clone();
        let prev_cb = cfg.monitor.audit_callback.take();
        cfg.monitor.audit_enabled = true;
        cfg.monitor.audit_callback = Some(Arc::new(move |ev: AuditEvent| {
            if let Ok(val) = serde_json::to_value(&ev) {
                let mut q = ring_cb.lock().unwrap();
                if q.len() >= MAX_AUDIT_RING {
                    q.pop_front();
                }
                q.push_back(val);
            }
            if let Some(cb) = &prev_cb {
                cb(ev);
            }
        }));
        Self {
            base_cfg: cfg,
            vm: None,
            snapshots: HashMap::new(),
            store,
            audit_ring,
        }
    }

    fn ensure_vm(&mut self) -> Result<&Vm> {
        if self.vm.is_none() {
            let vm = Vm::boot_for_mcp(self.base_cfg.clone(), &self.store.path)?;
            self.vm = Some(vm);
        }
        Ok(self.vm.as_ref().unwrap())
    }

    fn shutdown(&mut self) {
        if let Some(vm) = self.vm.take() {
            vm.shutdown();
        }
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "vm_exec",
            "description": "Execute a shell command inside the sandboxed Linux 7.x Wasm micro-VM (air-gapped by default unless configured with --net). Returns stdout, stderr, exit_code, and pid.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command executed via `sh -c <command>`" },
                    "cwd": { "type": "string", "description": "Optional working directory inside the guest" },
                    "user": { "type": "string", "description": "Optional guest user (e.g. 'root')" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional environment variables" },
                    "timeout_ms": { "type": "integer", "description": "Command timeout in milliseconds (default 30000)" }
                },
                "required": ["command"]
            }
        },
        {
            "name": "vm_snapshot",
            "description": "Capture a named in-memory snapshot of the VM's Copy-on-Write (:cow) workspaces and ext4 disk overlay so you can fork counterfactual branches or safely experiment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Snapshot identifier (e.g. 'before_refactor')" }
                },
                "required": ["name"]
            }
        },
        {
            "name": "vm_save_snapshot",
            "description": "Persist a named snapshot to a portable gzip-compressed .uksnap file on disk so it can be reloaded in a future session or shared.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Snapshot name previously created by vm_snapshot" },
                    "path": { "type": "string", "description": "New filename in the server's snapshot directory (e.g. 'checkpoint.uksnap'). Existing files are preserved." }
                },
                "required": ["name", "path"]
            }
        },
        {
            "name": "vm_load_snapshot",
            "description": "Load a portable .uksnap file for vm_branch_exec. Branches use the server's configured artifacts and mounts. Each saved workspace needs a corresponding :cow mount.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Name to register the loaded snapshot under" },
                    "path": { "type": "string", "description": "Filename in the server's snapshot directory (e.g. 'checkpoint.uksnap')" }
                },
                "required": ["name", "path"]
            }
        },
        {
            "name": "vm_branch_exec",
            "description": "Counterfactual execution: fork a disposable branch VM from a previously saved snapshot, run a command in isolation without mutating the parent VM or host files, and return stdout, stderr, exit_code, and staged workspace diffs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot": { "type": "string", "description": "Name of a snapshot created by vm_snapshot" },
                    "command": { "type": "string", "description": "Shell command to test inside the forked branch VM" },
                    "cwd": { "type": "string", "description": "Optional working directory inside the branch guest" },
                    "user": { "type": "string", "description": "Optional guest user (e.g. 'root')" },
                    "timeout_ms": { "type": "integer", "description": "Command timeout in milliseconds (default 30000)" }
                },
                "required": ["snapshot", "command"]
            }
        },
        {
            "name": "vm_diff",
            "description": "Inspect created, modified, and deleted files staged in Copy-on-Write (:cow) mounted workspaces without modifying the host filesystem.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "guest_path": { "type": "string", "description": "Optional specific :cow mount path (e.g. '/work'); omit to diff all :cow workspaces" }
                }
            }
        },
        {
            "name": "vm_read_file",
            "description": "Read the contents of a staged file inside a :cow workspace before committing it to the host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "guest_path": { "type": "string", "description": "Guest mount path (e.g. '/work')" },
                    "rel_path": { "type": "string", "description": "Relative file path inside the workspace (e.g. 'src/app.py')" }
                },
                "required": ["guest_path", "rel_path"]
            }
        },
        {
            "name": "vm_commit",
            "description": "Commit staged Copy-on-Write (:cow) changes to the host directory, with rollback if a change fails.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "guest_path": { "type": "string", "description": "Guest :cow mount path to commit (e.g. '/work')" }
                },
                "required": ["guest_path"]
            }
        },
        {
            "name": "vm_discard",
            "description": "Discard all staged Copy-on-Write (:cow) changes for a workspace, reverting it to the clean host directory state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "guest_path": { "type": "string", "description": "Guest :cow mount path to discard (e.g. '/work')" }
                },
                "required": ["guest_path"]
            }
        },
        {
            "name": "vm_inspect",
            "description": "Inspect live guest Linux processes via Level-3 SharedMemory VMI, boot timings, saved snapshots, and recent untamperable host-side audit events (DNS, TCP, decrypted VMI-TLS, sensitive file reads).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "max_events": { "type": "integer", "description": "Maximum number of recent audit events to return (default 50)" }
                }
            }
        }
    ])
}

fn call_tool(state: &mut McpState, name: &str, args: &Value) -> Result<Value> {
    match name {
        "vm_exec" => {
            let command = args
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'command'"))?;
            let mut opts = ExecOptions::shell(command);
            opts.cwd = args.get("cwd").and_then(|v| v.as_str()).map(str::to_string);
            opts.user = args
                .get("user")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Some(t) = args.get("timeout_ms").and_then(|v| v.as_u64()) {
                opts.timeout_ms = Some(clamp_timeout_ms(t));
            }
            if let Some(env_obj) = args.get("env").and_then(|v| v.as_object()) {
                let mut env = BTreeMap::new();
                for (k, v) in env_obj {
                    if let Some(s) = v.as_str() {
                        env.insert(k.clone(), s.to_string());
                    }
                }
                opts.env = env;
            }
            let vm = state.ensure_vm()?;
            let res = vm.exec(&opts)?;
            Ok(json!({
                "stdout": res.stdout_lossy(),
                "stderr": res.stderr_lossy(),
                "exit_code": res.exit_code,
                "signal": res.signal,
                "pid": res.pid,
                "ok": res.exit_code == Some(0) && res.signal.is_none(),
            }))
        }
        "vm_snapshot" => {
            let snap_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'name'"))?
                .to_string();
            if !state.snapshots.contains_key(&snap_name)
                && state.snapshots.len() >= MAX_MCP_SNAPSHOTS
            {
                bail!("snapshot limit reached (max {MAX_MCP_SNAPSHOTS})");
            }
            let vm = state.ensure_vm()?;
            let snap = vm.snapshot()?;
            let workspace_count = snap.workspaces.len();
            let has_disk = snap.disk.is_some();
            state.snapshots.insert(snap_name.clone(), snap);
            Ok(json!({
                "snapshot": snap_name,
                "workspaces": workspace_count,
                "has_disk": has_disk,
            }))
        }
        "vm_save_snapshot" => {
            let snap_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'name'"))?;
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'path'"))?;
            let snap = state
                .snapshots
                .get(snap_name)
                .ok_or_else(|| format_err!("unknown snapshot {snap_name:?}"))?;
            let bytes = state.store.save(path, snap)?;
            Ok(json!({
                "saved": true,
                "snapshot": snap_name,
                "path": path,
                "bytes": bytes,
            }))
        }
        "vm_load_snapshot" => {
            let snap_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'name'"))?
                .to_string();
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'path'"))?;
            if !state.snapshots.contains_key(&snap_name)
                && state.snapshots.len() >= MAX_MCP_SNAPSHOTS
            {
                bail!("snapshot limit reached (max {MAX_MCP_SNAPSHOTS})");
            }
            let snap = state.store.load(path)?;
            let workspace_count = snap.workspaces.len();
            let has_disk = snap.disk.is_some();
            state.snapshots.insert(snap_name.clone(), snap);
            Ok(json!({
                "loaded": true,
                "snapshot": snap_name,
                "path": path,
                "workspaces": workspace_count,
                "has_disk": has_disk,
            }))
        }
        "vm_branch_exec" => {
            let snap_name = args
                .get("snapshot")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'snapshot'"))?;
            let command = args
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'command'"))?;
            let snap = state
                .snapshots
                .get(snap_name)
                .ok_or_else(|| format_err!("unknown snapshot {snap_name:?}"))?
                .clone();
            let mut opts = ExecOptions::shell(command);
            opts.cwd = args.get("cwd").and_then(|v| v.as_str()).map(str::to_string);
            opts.user = args
                .get("user")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Some(t) = args.get("timeout_ms").and_then(|v| v.as_u64()) {
                opts.timeout_ms = Some(clamp_timeout_ms(t));
            }
            let branch = snap.boot_with_runtime_policy(&state.base_cfg, &state.store.path)?;
            let res = branch.exec(&opts)?;
            let diffs: Vec<Value> = branch
                .diff_all_workspaces()
                .into_iter()
                .map(|d| {
                    json!({
                        "guest_path": d.guest_path,
                        "created": d.created,
                        "modified": d.modified,
                        "deleted": d.deleted,
                    })
                })
                .collect();
            branch.shutdown();
            Ok(json!({
                "snapshot": snap_name,
                "stdout": res.stdout_lossy(),
                "stderr": res.stderr_lossy(),
                "exit_code": res.exit_code,
                "signal": res.signal,
                "ok": res.exit_code == Some(0) && res.signal.is_none(),
                "diffs": diffs,
            }))
        }
        "vm_diff" => {
            let vm = state.ensure_vm()?;
            let diffs = if let Some(gp) = args.get("guest_path").and_then(|v| v.as_str()) {
                vec![vm.workspace_diff(gp)?]
            } else {
                vm.diff_all_workspaces()
            };
            let out: Vec<Value> = diffs
                .into_iter()
                .map(|d| {
                    json!({
                        "guest_path": d.guest_path,
                        "created": d.created,
                        "modified": d.modified,
                        "deleted": d.deleted,
                    })
                })
                .collect();
            Ok(json!({ "diffs": out }))
        }
        "vm_read_file" => {
            let gp = args
                .get("guest_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'guest_path'"))?;
            let rel = args
                .get("rel_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'rel_path'"))?;
            let vm = state.ensure_vm()?;
            match vm.read_workspace_file(gp, rel)? {
                Some(bytes) => Ok(json!({
                    "exists": true,
                    "bytes": bytes.len(),
                    "content": String::from_utf8_lossy(&bytes),
                })),
                None => Ok(json!({ "exists": false })),
            }
        }
        "vm_commit" => {
            let gp = args
                .get("guest_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'guest_path'"))?;
            let vm = state.ensure_vm()?;
            let d = vm.commit_workspace(gp)?;
            Ok(json!({
                "committed": true,
                "guest_path": d.guest_path,
                "created": d.created,
                "modified": d.modified,
                "deleted": d.deleted,
            }))
        }
        "vm_discard" => {
            let gp = args
                .get("guest_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format_err!("missing required string argument 'guest_path'"))?;
            let vm = state.ensure_vm()?;
            vm.discard_workspace(gp)?;
            Ok(json!({ "discarded": true, "guest_path": gp }))
        }
        "vm_inspect" => {
            let max_events = args
                .get("max_events")
                .and_then(|v| v.as_u64())
                .unwrap_or(50) as usize;
            let (booted, procs, timings) = if let Some(vm) = &state.vm {
                let procs: Vec<Value> = vm
                    .active_processes()
                    .into_iter()
                    .map(|p| {
                        json!({
                            "pid": p.pid,
                            "tgid": p.tgid,
                            "ppid": p.ppid,
                            "comm": p.comm,
                        })
                    })
                    .collect();
                (true, procs, serde_json::to_value(vm.timings()).ok())
            } else {
                (false, Vec::new(), None)
            };
            let events: Vec<Value> = {
                let q = state.audit_ring.lock().unwrap();
                let skip = q.len().saturating_sub(max_events);
                q.iter().skip(skip).cloned().collect()
            };
            let mut snap_names: Vec<&String> = state.snapshots.keys().collect();
            snap_names.sort();
            Ok(json!({
                "booted": booted,
                "timings": timings,
                "snapshots": snap_names,
                "active_processes": procs,
                "audit_events": events,
            }))
        }
        other => Err(format_err!("unknown tool: {other}")),
    }
}

fn handle_request(state: &mut McpState, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC notifications (no `id`) must not receive a response.
    let id = id?;

    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(MCP_PROTOCOL_VERSION);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "unkernel-rs",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": tool_definitions()
            }
        })),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let tool_args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(state, tool_name, &tool_args) {
                Ok(result_val) => {
                    let text = serde_json::to_string_pretty(&result_val)
                        .unwrap_or_else(|_| result_val.to_string());
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    }))
                }
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("{err:#}") }],
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        })),
    }
}

/// Run the MCP JSON-RPC 2.0 server reading newline-delimited requests from `reader`
/// and writing responses to `writer`. Shuts down the VM cleanly when `reader` reaches EOF.
pub fn run_mcp_with_io<R: BufRead, W: Write>(cfg: VmConfig, reader: R, writer: W) -> Result<()> {
    run_mcp_with_store(cfg, None, reader, writer)
}

fn run_mcp_with_store<R: BufRead, W: Write>(
    cfg: VmConfig,
    snapshot_dir: Option<PathBuf>,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    let path = snapshot_dir.unwrap_or_else(|| {
        cfg.cache_dir
            .clone()
            .unwrap_or_else(crate::cache::default_cache_dir)
            .join("snapshots")
    });
    let mut state = McpState::new(cfg, SnapshotStore::open(&path)?);
    loop {
        let line = match read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": format!("Request line exceeds {} MiB limit", MAX_MCP_LINE_BYTES / (1024 * 1024))
                    }
                });
                serde_json::to_writer(&mut writer, &resp)?;
                writer.write_all(b"\n")?;
                writer.flush()?;
                continue;
            }
            Ok(BoundedLine::Line(l)) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_request(&mut state, &req),
            Err(e) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": format!("Parse error: {e}")
                }
            })),
        };
        if let Some(resp) = resp {
            serde_json::to_writer(&mut writer, &resp)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    state.shutdown();
    Ok(())
}

/// Run the MCP server on process `stdin` / `stdout` (the standard MCP stdio transport).
pub fn run_mcp_stdio(cfg: VmConfig) -> Result<()> {
    run_mcp_stdio_in(cfg, None)
}

/// Run the stdio server with an operator-selected directory for portable snapshots.
pub fn run_mcp_stdio_in(cfg: VmConfig, snapshot_dir: Option<PathBuf>) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_mcp_with_store(cfg, snapshot_dir, stdin.lock(), stdout.lock())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_filenames_are_portable_single_components() {
        assert!(SnapshotStore::filename("warm-01.test.uksnap").is_ok());
        for name in [
            "",
            ".uksnap",
            "../test.uksnap",
            "/test.uksnap",
            "a\\test.uksnap",
            "a:b.uksnap",
            "CON.uksnap",
            "com1.test.uksnap",
            "a.txt",
        ] {
            assert!(SnapshotStore::filename(name).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_reads_reject_links() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = SnapshotStore::open(&temp.path().join("snapshots"))?;
        std::os::unix::fs::symlink("missing.uksnap", store.path.join("link.uksnap"))?;
        assert!(
            store
                .load("link.uksnap")
                .unwrap_err()
                .to_string()
                .contains("regular snapshot file")
        );
        Ok(())
    }

    #[test]
    fn bounded_line_rejects_oversized_frames_and_recovers() {
        let input = b"oversized-line-exceeding-limit\n{\"ok\":true}\n";
        let mut reader = io::BufReader::new(&input[..]);
        assert!(matches!(
            read_bounded_line(&mut reader, 16).unwrap(),
            BoundedLine::TooLong
        ));
        match read_bounded_line(&mut reader, 16).unwrap() {
            BoundedLine::Line(line) => assert_eq!(line.trim(), "{\"ok\":true}"),
            _ => panic!("expected recovery on subsequent line"),
        }
        assert!(matches!(
            read_bounded_line(&mut reader, 16).unwrap(),
            BoundedLine::Eof
        ));
    }

    #[test]
    fn timeout_ms_is_clamped_within_bounds() {
        assert_eq!(clamp_timeout_ms(0), 1);
        assert_eq!(clamp_timeout_ms(30_000), 30_000);
        assert_eq!(clamp_timeout_ms(u64::MAX), MAX_MCP_TIMEOUT_MS);
    }
}

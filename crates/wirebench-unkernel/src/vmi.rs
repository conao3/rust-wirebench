//! Host-side Virtual Machine Introspection (VMI) for the guest Linux kernel inside
//! `wasmtime::SharedMemory`.
//!
//! Dynamically auto-calibrates Linux `struct task_struct` field offsets (`comm`, `pid`, `tgid`,
//! `real_parent`) at boot from `swapper/0`, `kthreadd`, and kernel worker threads — requiring
//! **zero** guest agents, **zero** kernel patches, and **zero** hardcoded offsets.
//!
//! Because all inspection runs directly on `SharedMemory` in host Rust, guest `root` cannot
//! detect, forge, or silence process monitoring, and [`VmiTracker::active_processes`] works
//! even while the guest VM is completely frozen via [`crate::Vm::pause`].

use crate::monitor::{AuditEvent, Monitor, now_unix_ms};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use wasmtime::SharedMemory;

const MAX_CPUS: usize = crate::host::MAX_VCPUS as usize;

/// Guest Linux process metadata extracted directly from `struct task_struct` in `SharedMemory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub comm: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskStructOffsets {
    pub comm_off: usize,
    pub pid_off: usize,
    pub tgid_off: usize,
    pub parent_off: usize,
    pub ptr_size: usize,
}

/// Untamperable host-side process tracker backed by `SharedMemory` introspection.
pub struct VmiTracker {
    memory: SharedMemory,
    memory_bytes: usize,
    current_tasks: [AtomicU64; MAX_CPUS],
    offsets: OnceLock<TaskStructOffsets>,
    calibration_requested: AtomicBool,
    state: Mutex<VmiState>,
}

struct VmiState {
    /// First task_struct ever switched away from (always `swapper/0`).
    swapper_addr: Option<usize>,
    /// Live `task_struct` addresses currently tracked by the cooperative scheduler.
    live_tasks: HashSet<usize>,
    /// Number of live tasks observed during the last failed lazy calibration attempt.
    last_calibration_tasks: usize,
    /// Last emitted `(pid, comm)` per `task_struct` address (detects `fork` and `execve` comm updates).
    known_procs: HashMap<usize, (u32, String)>,
    /// Most recently scheduled userspace process (non-kthreadd child) for attributing workqueue I/O
    /// such as Linux `p9_write_work` (`kworker/*`).
    last_user_proc: Option<ProcInfo>,
    /// Process snapshot captured synchronously inside `wasm_driver_vsock_send` (port 564 / 9P).
    last_p9_proc: Option<ProcInfo>,
    /// Process snapshot captured synchronously inside `wasm_driver_net_send`.
    last_net_proc: Option<ProcInfo>,
}

fn is_user_task(info: &ProcInfo) -> bool {
    info.pid > 0 && info.pid != 2 && info.ppid != 2
}

fn format_comm(slice: &[u8]) -> String {
    if slice.is_empty() {
        return "<unnamed>".to_string();
    }
    let mut out = String::with_capacity(slice.len());
    for &b in slice {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

impl VmiTracker {
    pub fn new(memory: SharedMemory, memory_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            memory,
            memory_bytes,
            current_tasks: std::array::from_fn(|_| AtomicU64::new(0)),
            offsets: OnceLock::new(),
            calibration_requested: AtomicBool::new(false),
            state: Mutex::new(VmiState {
                swapper_addr: None,
                live_tasks: HashSet::new(),
                last_calibration_tasks: 0,
                known_procs: HashMap::new(),
                last_user_proc: None,
                last_p9_proc: None,
                last_net_proc: None,
            }),
        })
    }

    pub fn offsets(&self) -> Option<TaskStructOffsets> {
        self.offsets.get().copied()
    }

    pub(crate) fn seed_offsets(&self, off: TaskStructOffsets) {
        let _ = self.offsets.set(off);
    }

    fn mem_read(&self, addr: usize, dst: &mut [u8]) -> bool {
        if addr == 0 {
            return false;
        }
        let Some(end) = addr.checked_add(dst.len()) else {
            return false;
        };
        if end > self.memory_bytes {
            return false;
        }
        let data = self.memory.data();
        if end > data.len() {
            return false;
        }
        let mut off = 0usize;
        let len = dst.len();
        while off < len && !(data[addr + off].get() as usize).is_multiple_of(4) {
            dst[off] =
                unsafe { AtomicU8::from_ptr(data[addr + off].get()).load(Ordering::Relaxed) };
            off += 1;
        }
        while len - off >= 4 {
            let word = unsafe {
                AtomicU32::from_ptr(data[addr + off].get().cast()).load(Ordering::Relaxed)
            };
            dst[off..off + 4].copy_from_slice(&word.to_ne_bytes());
            off += 4;
        }
        while off < len {
            dst[off] =
                unsafe { AtomicU8::from_ptr(data[addr + off].get()).load(Ordering::Relaxed) };
            off += 1;
        }
        true
    }

    fn read_u32(&self, addr: usize) -> Option<u32> {
        let mut buf = [0u8; 4];
        if self.mem_read(addr, &mut buf) {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn read_ptr(&self, addr: usize, ptr_size: usize) -> Option<usize> {
        if ptr_size == 4 {
            self.read_u32(addr).map(|v| v as usize)
        } else {
            let mut buf = [0u8; 8];
            if self.mem_read(addr, &mut buf) {
                Some(u64::from_le_bytes(buf) as usize)
            } else {
                None
            }
        }
    }

    fn read_comm_strict(&self, task_addr: usize, comm_off: usize) -> Option<String> {
        let mut buf = [0u8; 16];
        if !self.mem_read(task_addr.checked_add(comm_off)?, &mut buf) {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if end == 0 {
            return None;
        }
        let slice = &buf[..end];
        if !slice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return None;
        }
        std::str::from_utf8(slice).ok().map(str::to_string)
    }

    fn read_comm(&self, task_addr: usize, comm_off: usize) -> Option<String> {
        let mut buf = [0u8; 16];
        if !self.mem_read(task_addr.checked_add(comm_off)?, &mut buf) {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Some(format_comm(&buf[..end]))
    }

    /// Read a [`ProcInfo`] directly from a guest `struct task_struct *` address in `SharedMemory`.
    pub fn read_proc(&self, task_addr: usize) -> Option<ProcInfo> {
        if task_addr == 0 || task_addr >= self.memory_bytes {
            return None;
        }
        let off = *self.offsets.get()?;
        let pid = self.read_u32(task_addr.checked_add(off.pid_off)?)?;
        let tgid = self.read_u32(task_addr.checked_add(off.tgid_off)?)?;
        let comm = self.read_comm(task_addr, off.comm_off)?;
        let parent_ptr = self.read_ptr(task_addr.checked_add(off.parent_off)?, off.ptr_size)?;
        let ppid = if parent_ptr != 0 && parent_ptr != task_addr && parent_ptr < self.memory_bytes {
            parent_ptr
                .checked_add(off.pid_off)
                .and_then(|a| self.read_u32(a))
                .unwrap_or(0)
        } else {
            0
        };
        Some(ProcInfo {
            pid,
            tgid,
            ppid,
            comm,
        })
    }

    /// Auto-calibrate `struct task_struct` offsets directly from live boot tasks in `SharedMemory`.
    /// Safe to call multiple times; locks offsets permanently once verified.
    pub fn calibrate(&self) -> Option<TaskStructOffsets> {
        self.calibration_requested.store(true, Ordering::Release);
        if let Some(off) = self.offsets.get() {
            return Some(*off);
        }
        let (swapper_hint, tasks): (Option<usize>, Vec<usize>) = {
            let st = self.state.lock().unwrap();
            (
                st.swapper_addr.filter(|&a| a > 0 && a < self.memory_bytes),
                st.live_tasks
                    .iter()
                    .copied()
                    .filter(|&a| a > 0 && a < self.memory_bytes)
                    .collect(),
            )
        };
        if tasks.len() < 3 {
            return None;
        }

        // 1. Locate `comm_off` by finding "swapper/0\0" and verifying "kthreadd\0" at the same offset
        let mut scan_candidates = Vec::new();
        if let Some(sw) = swapper_hint {
            scan_candidates.push(sw);
        }
        for &t in &tasks {
            if Some(t) != swapper_hint {
                scan_candidates.push(t);
            }
        }

        let mut found_comm: Option<(usize, usize, usize)> = None; // (comm_off, swapper_addr, kthreadd_addr)
        let mut buf = vec![0u8; 4096];
        for sw_addr in scan_candidates {
            if sw_addr == 0 || sw_addr >= self.memory_bytes || !self.mem_read(sw_addr, &mut buf) {
                continue;
            }
            for pos in find_subslice_all(&buf, b"swapper/0\0") {
                for &other in &tasks {
                    if other == sw_addr || other >= self.memory_bytes {
                        continue;
                    }
                    let Some(k_comm_addr) = other.checked_add(pos) else {
                        continue;
                    };
                    let mut kb = [0u8; 9];
                    if self.mem_read(k_comm_addr, &mut kb) && &kb == b"kthreadd\0" {
                        found_comm = Some((pos, sw_addr, other));
                        break;
                    }
                }
                if found_comm.is_some() {
                    break;
                }
            }
            if found_comm.is_some() {
                break;
            }
        }
        let (comm_off, swapper_addr, kthreadd_addr) = found_comm?;

        // 2. Locate `(pid_off, tgid_off, parent_off, ptr_size)` using structural invariants:
        //    - swapper/0: pid=0, tgid=0
        //    - kthreadd:  pid=2, tgid=2, real_parent == swapper_addr
        //    - kernel children (kworker/*, etc.): real_parent == kthreadd_addr, pid == tgid > 2,
        //      and printable ASCII `comm` during initial calibration
        let mut sw_buf = vec![0u8; 4096];
        let mut kt_buf = vec![0u8; 4096];
        if !self.mem_read(swapper_addr, &mut sw_buf) || !self.mem_read(kthreadd_addr, &mut kt_buf) {
            return None;
        }

        let search_limit = comm_off.saturating_add(256).min(4096 - 48);
        for pid_off in (0..search_limit).step_by(4) {
            let sw_pid = u32::from_le_bytes(sw_buf[pid_off..pid_off + 4].try_into().unwrap());
            let sw_tgid = u32::from_le_bytes(sw_buf[pid_off + 4..pid_off + 8].try_into().unwrap());
            if sw_pid != 0 || sw_tgid != 0 {
                continue;
            }
            let kt_pid = u32::from_le_bytes(kt_buf[pid_off..pid_off + 4].try_into().unwrap());
            let kt_tgid = u32::from_le_bytes(kt_buf[pid_off + 4..pid_off + 8].try_into().unwrap());
            if kt_pid != 2 || kt_tgid != 2 {
                continue;
            }

            // Look for `real_parent` pointer right after `tgid` (within +8..+64 bytes)
            for ptr_size in [4usize, 8usize] {
                let mut parent_off = pid_off + 8;
                // Align to ptr_size
                parent_off = (parent_off + ptr_size - 1) & !(ptr_size - 1);
                let max_parent = (pid_off + 64).min(4096 - ptr_size);
                while parent_off <= max_parent {
                    let kt_parent = if ptr_size == 4 {
                        u32::from_le_bytes(kt_buf[parent_off..parent_off + 4].try_into().unwrap())
                            as usize
                    } else {
                        u64::from_le_bytes(kt_buf[parent_off..parent_off + 8].try_into().unwrap())
                            as usize
                    };
                    if kt_parent == swapper_addr {
                        // Confirm at least 2 other tasks have real_parent == kthreadd_addr with sane PIDs
                        let mut matched_children = 0usize;
                        for &t in &tasks {
                            if t == swapper_addr || t == kthreadd_addr || t >= self.memory_bytes {
                                continue;
                            }
                            let (Some(p_addr), Some(tg_addr), Some(par_addr)) = (
                                t.checked_add(pid_off),
                                t.checked_add(pid_off + 4),
                                t.checked_add(parent_off),
                            ) else {
                                continue;
                            };
                            if let (Some(p), Some(tg), Some(par)) = (
                                self.read_u32(p_addr),
                                self.read_u32(tg_addr),
                                self.read_ptr(par_addr, ptr_size),
                            ) && par == kthreadd_addr
                                && p > 2
                                && p < 65_536
                                && tg == p
                                && self.read_comm_strict(t, comm_off).is_some()
                            {
                                matched_children += 1;
                            }
                        }
                        if matched_children >= 2 {
                            let off = TaskStructOffsets {
                                comm_off,
                                pid_off,
                                tgid_off: pid_off + 4,
                                parent_off,
                                ptr_size,
                            };
                            let _ = self.offsets.set(off);
                            // Seed known_procs with currently live tasks so boot-time kernel threads don't spam execs
                            let mut st = self.state.lock().unwrap();
                            for &t in &tasks {
                                if let Some(info) = self.read_proc(t) {
                                    st.known_procs.insert(t, (info.pid, info.comm));
                                }
                            }
                            return Some(off);
                        }
                    }
                    parent_off += ptr_size;
                }
            }
        }
        None
    }

    /// Record a task switch on the boot CPU.
    pub fn on_switch(&self, prev: i64, next: i64, prev_dead: i32, monitor: &Monitor) {
        self.on_cpu_switch(0, prev, next, prev_dead, monitor)
    }

    pub(crate) fn on_cpu_switch(
        &self,
        cpu: usize,
        prev: i64,
        next: i64,
        prev_dead: i32,
        monitor: &Monitor,
    ) {
        let prev_addr = prev as u64 as usize;
        let next_addr = next as u64 as usize;
        let prev_valid = prev_addr != 0 && prev_addr < self.memory_bytes;
        let next_valid = next_addr != 0 && next_addr < self.memory_bytes;

        if cpu < MAX_CPUS {
            self.current_tasks[cpu].store(
                if next_valid { next_addr as u64 } else { 0 },
                Ordering::Release,
            );
        }

        let mut events_to_emit: Vec<AuditEvent> = Vec::new();
        let mut try_lazy_calibrate = false;
        let calibrated = self.offsets.get().is_some();

        {
            let mut st = self.state.lock().unwrap();
            if cpu == 0 && st.swapper_addr.is_none() && prev_valid {
                st.swapper_addr = Some(prev_addr);
            }
            if prev_dead != 0 {
                st.live_tasks.remove(&prev_addr);
                let live_info = if calibrated && prev_valid {
                    self.read_proc(prev_addr)
                } else {
                    None
                };
                let prev_known = st.known_procs.remove(&prev_addr);
                if calibrated && monitor.is_active() {
                    if let Some(info) = live_info
                        && info.pid > 0
                    {
                        let changed = match &prev_known {
                            Some((old_pid, old_comm)) => {
                                *old_pid != info.pid || *old_comm != info.comm
                            }
                            None => true,
                        };
                        if changed {
                            events_to_emit.push(AuditEvent::ProcExec {
                                ts_ms: now_unix_ms(),
                                pid: info.pid,
                                ppid: info.ppid,
                                comm: info.comm.clone(),
                            });
                        }
                        events_to_emit.push(AuditEvent::ProcExit {
                            ts_ms: now_unix_ms(),
                            pid: info.pid,
                            comm: info.comm,
                        });
                    } else if let Some((pid, comm)) = prev_known
                        && pid > 0
                    {
                        events_to_emit.push(AuditEvent::ProcExit {
                            ts_ms: now_unix_ms(),
                            pid,
                            comm,
                        });
                    }
                }
            } else if prev_valid {
                st.live_tasks.insert(prev_addr);
            }
            if next_valid {
                st.live_tasks.insert(next_addr);
            }

            if calibrated {
                let emit_active = monitor.is_active();
                for &(addr, valid) in &[(prev_addr, prev_valid), (next_addr, next_valid)] {
                    if !valid || (addr == prev_addr && prev_dead != 0) {
                        continue;
                    }
                    if let Some(info) = self.read_proc(addr)
                        && info.pid > 0
                    {
                        if is_user_task(&info) {
                            st.last_user_proc = Some(info.clone());
                        }
                        if emit_active {
                            let changed = match st.known_procs.get(&addr) {
                                Some((old_pid, old_comm)) => {
                                    *old_pid != info.pid || *old_comm != info.comm
                                }
                                None => true,
                            };
                            if changed {
                                st.known_procs.insert(addr, (info.pid, info.comm.clone()));
                                events_to_emit.push(AuditEvent::ProcExec {
                                    ts_ms: now_unix_ms(),
                                    pid: info.pid,
                                    ppid: info.ppid,
                                    comm: info.comm,
                                });
                            }
                        }
                    }
                }
            } else if self.calibration_requested.load(Ordering::Acquire)
                && st.live_tasks.len() >= 3
                && st.live_tasks.len() != st.last_calibration_tasks
            {
                st.last_calibration_tasks = st.live_tasks.len();
                try_lazy_calibrate = true;
            }
        }

        if try_lazy_calibrate
            && self.calibrate().is_some()
            && next_valid
            && let Some(info) = self.read_proc(next_addr)
            && info.pid > 0
            && is_user_task(&info)
        {
            self.state.lock().unwrap().last_user_proc = Some(info);
        }

        for ev in events_to_emit {
            monitor.emit(ev);
        }
    }

    /// Hook called on `wasm_stack_drop(task)`.
    pub fn on_stack_drop(&self, task: i64, monitor: &Monitor) {
        let addr = task as u64 as usize;
        let removed = {
            let mut st = self.state.lock().unwrap();
            st.live_tasks.remove(&addr);
            st.known_procs.remove(&addr)
        };
        if let Some((pid, comm)) = removed
            && self.offsets.get().is_some()
            && pid > 0
            && monitor.is_active()
        {
            monitor.emit(AuditEvent::ProcExit {
                ts_ms: now_unix_ms(),
                pid,
                comm,
            });
        }
    }

    /// Read the currently executing guest process on `cpu` (if calibrated).
    pub fn current_proc_on_cpu(&self, cpu: usize) -> Option<ProcInfo> {
        let slot = self.current_tasks.get(cpu)?;
        let addr = slot.load(Ordering::Acquire) as usize;
        if addr == 0 || addr >= self.memory_bytes {
            return None;
        }
        self.read_proc(addr)
    }

    /// Read the currently executing guest process on CPU 0 (if calibrated).
    pub fn current_proc(&self) -> Option<ProcInfo> {
        self.current_proc_on_cpu(0)
    }

    /// Record the guest process currently sending a 9P (vsock port 564) request on CPU 0.
    pub fn record_p9_tx(&self, monitor: &Monitor) {
        self.record_p9_tx_on_cpu(0, monitor);
    }

    /// Record the guest process currently sending a 9P (vsock port 564) request on `cpu`.
    /// Linux `net/9p/trans_fd` dispatches TX via `p9_write_work` on `kworker/*`, so when `current`
    /// is a kernel thread (`ppid == 2`), attribute the request to the userspace task that just
    /// yielded into it.
    pub(crate) fn record_p9_tx_on_cpu(&self, cpu: usize, monitor: &Monitor) {
        let Some(slot) = self.current_tasks.get(cpu) else {
            return;
        };
        let addr = slot.load(Ordering::Acquire) as usize;
        if let Some(info) = self.read_proc(addr) {
            let mut emit_exec = None;
            {
                let mut st = self.state.lock().unwrap();
                if info.pid > 0 {
                    let changed = match st.known_procs.get(&addr) {
                        Some((p, c)) => *p != info.pid || *c != info.comm,
                        None => true,
                    };
                    if changed && monitor.is_active() {
                        st.known_procs.insert(addr, (info.pid, info.comm.clone()));
                        emit_exec = Some(AuditEvent::ProcExec {
                            ts_ms: now_unix_ms(),
                            pid: info.pid,
                            ppid: info.ppid,
                            comm: info.comm.clone(),
                        });
                    }
                }
                if is_user_task(&info) {
                    st.last_user_proc = Some(info.clone());
                    st.last_p9_proc = Some(info);
                } else if let Some(user_proc) = st.last_user_proc.clone() {
                    st.last_p9_proc = Some(user_proc);
                } else if info.pid > 0 {
                    st.last_p9_proc = Some(info);
                }
            }
            if let Some(ev) = emit_exec {
                monitor.emit(ev);
            }
        }
    }

    /// Record the guest process currently sending a network frame on CPU 0.
    pub fn record_net_tx(&self, monitor: &Monitor) {
        self.record_net_tx_on_cpu(0, monitor);
    }

    /// Record the guest process currently sending a network frame on `cpu`.
    pub(crate) fn record_net_tx_on_cpu(&self, cpu: usize, monitor: &Monitor) {
        let Some(slot) = self.current_tasks.get(cpu) else {
            return;
        };
        let addr = slot.load(Ordering::Acquire) as usize;
        if let Some(info) = self.read_proc(addr) {
            let mut emit_exec = None;
            {
                let mut st = self.state.lock().unwrap();
                if info.pid > 0 {
                    let changed = match st.known_procs.get(&addr) {
                        Some((p, c)) => *p != info.pid || *c != info.comm,
                        None => true,
                    };
                    if changed && monitor.is_active() {
                        st.known_procs.insert(addr, (info.pid, info.comm.clone()));
                        emit_exec = Some(AuditEvent::ProcExec {
                            ts_ms: now_unix_ms(),
                            pid: info.pid,
                            ppid: info.ppid,
                            comm: info.comm.clone(),
                        });
                    }
                }
                if is_user_task(&info) {
                    st.last_user_proc = Some(info.clone());
                    st.last_net_proc = Some(info);
                } else if let Some(user_proc) = st.last_user_proc.clone() {
                    st.last_net_proc = Some(user_proc);
                } else if st.last_net_proc.is_none() && info.pid > 0 {
                    st.last_net_proc = Some(info);
                }
            }
            if let Some(ev) = emit_exec {
                monitor.emit(ev);
            }
        }
    }

    /// Best-effort process attribution for an active 9P filesystem request.
    pub fn last_p9_proc(&self) -> Option<ProcInfo> {
        let st = self.state.lock().unwrap();
        st.last_p9_proc
            .clone()
            .or_else(|| st.last_user_proc.clone())
            .or_else(|| self.current_proc())
    }

    /// Best-effort process attribution for an active network request.
    pub fn last_net_proc(&self) -> Option<ProcInfo> {
        let st = self.state.lock().unwrap();
        st.last_net_proc
            .clone()
            .or_else(|| st.last_user_proc.clone())
            .or_else(|| self.current_proc())
    }

    /// Snapshot all currently live guest processes directly from `SharedMemory` (sorted by PID).
    /// Works instantaneously even while the guest VM is completely frozen via [`crate::Vm::pause`].
    pub fn active_processes(&self) -> Vec<ProcInfo> {
        if self.offsets.get().is_none() {
            return Vec::new();
        }
        let addrs: Vec<usize> = self
            .state
            .lock()
            .unwrap()
            .live_tasks
            .iter()
            .copied()
            .collect();
        let mut procs: Vec<ProcInfo> = addrs
            .into_iter()
            .filter_map(|addr| self.read_proc(addr))
            .collect();
        procs.sort_by_key(|p| (p.pid, p.tgid));
        procs.dedup_by_key(|p| p.pid);
        procs
    }
}

fn find_subslice_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..=haystack.len() - needle.len() {
        if &haystack[i..i + needle.len()] == needle {
            out.push(i);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::{MonitorConfig, PauseController};
    use wasmtime::{Config, Engine, MemoryType};

    fn test_memory(pages: u32) -> (Engine, SharedMemory, usize) {
        let mut cfg = Config::new();
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        let engine = Engine::new(&cfg).unwrap();
        let mem = SharedMemory::new(&engine, MemoryType::shared(pages, pages)).unwrap();
        (engine, mem, (pages as usize) * 65536)
    }

    fn write_bytes(mem: &SharedMemory, addr: usize, src: &[u8]) {
        let data = mem.data();
        for (i, &b) in src.iter().enumerate() {
            unsafe {
                AtomicU8::from_ptr(data[addr + i].get()).store(b, Ordering::Relaxed);
            }
        }
    }

    fn write_task(
        mem: &SharedMemory,
        addr: usize,
        pid: u32,
        tgid: u32,
        parent: usize,
        comm: &[u8],
    ) {
        // Synthetic task_struct layout: pid@0x100, tgid@0x104, real_parent@0x108 (u64), comm@0x200
        write_bytes(mem, addr + 0x100, &pid.to_le_bytes());
        write_bytes(mem, addr + 0x104, &tgid.to_le_bytes());
        write_bytes(mem, addr + 0x108, &(parent as u64).to_le_bytes());
        let mut comm_buf = [0u8; 16];
        let n = comm.len().min(16);
        comm_buf[..n].copy_from_slice(&comm[..n]);
        write_bytes(mem, addr + 0x200, &comm_buf);
    }

    #[test]
    fn find_subslice_all_finds_multiple_matches() {
        assert_eq!(
            find_subslice_all(b"xxswapper/0\0yy", b"swapper/0\0"),
            vec![2]
        );
        assert_eq!(find_subslice_all(b"abcabc", b"abc"), vec![0, 3]);
        assert!(find_subslice_all(b"short", b"muchlonger").is_empty());
    }

    #[test]
    fn vmi_handles_empty_and_non_printable_comm_and_multi_vcpu_tracking() {
        let (engine, mem, bytes) = test_memory(2);
        let pause = PauseController::new(engine);
        let monitor = Monitor::new(MonitorConfig::default(), pause);
        let vmi = VmiTracker::new(mem.clone(), bytes);

        let swapper = 0x1000usize;
        let kthreadd = 0x3000usize;
        let kw0 = 0x5000usize;
        let kw1 = 0x7000usize;
        let benign = 0x9000usize;
        let unnamed = 0xb000usize;
        let control = 0xd000usize;

        write_task(&mem, swapper, 0, 0, swapper, b"swapper/0");
        write_task(&mem, kthreadd, 2, 2, swapper, b"kthreadd");
        write_task(&mem, kw0, 10, 10, kthreadd, b"kworker/0:0");
        write_task(&mem, kw1, 11, 11, kthreadd, b"kworker/1:0");
        write_task(&mem, benign, 100, 100, 1, b"sh");
        write_task(&mem, unnamed, 200, 200, benign, b"");
        write_task(&mem, control, 201, 201, benign, b"\x01\x1bfoo");

        // Request calibration before enough tasks exist, then confirm lazy calibration triggers on switch.
        assert!(vmi.calibrate().is_none());
        vmi.on_cpu_switch(0, swapper as i64, kthreadd as i64, 0, &monitor);
        vmi.on_cpu_switch(0, kthreadd as i64, kw0 as i64, 0, &monitor);
        assert!(vmi.offsets().is_none());
        vmi.on_cpu_switch(0, kw0 as i64, kw1 as i64, 0, &monitor);
        assert!(vmi.offsets().is_some());

        // Schedule benign process on CPU 0, then unnamed process on CPU 3, then non-ASCII on CPU 15.
        vmi.on_cpu_switch(0, kw1 as i64, benign as i64, 0, &monitor);
        assert_eq!(vmi.current_proc().unwrap().comm, "sh");

        vmi.on_cpu_switch(3, kw1 as i64, unnamed as i64, 0, &monitor);
        let p_unnamed = vmi.current_proc_on_cpu(3).expect("unnamed proc visible");
        assert_eq!(p_unnamed.pid, 200);
        assert_eq!(p_unnamed.comm, "<unnamed>");
        vmi.record_p9_tx_on_cpu(3, &monitor);
        assert_eq!(vmi.last_p9_proc().unwrap().pid, 200);
        assert_eq!(vmi.last_p9_proc().unwrap().comm, "<unnamed>");

        vmi.on_cpu_switch(15, kw0 as i64, control as i64, 0, &monitor);
        let p_ctrl = vmi.current_proc_on_cpu(15).expect("escaped proc visible");
        assert_eq!(p_ctrl.pid, 201);
        assert_eq!(p_ctrl.comm, "\\x01\\x1bfoo");
        vmi.record_net_tx_on_cpu(15, &monitor);
        assert_eq!(vmi.last_net_proc().unwrap().pid, 201);

        // Out-of-bounds task pointers must be ignored safely.
        vmi.on_cpu_switch(1, (bytes + 0x1000) as i64, usize::MAX as i64, 0, &monitor);
        assert!(vmi.current_proc_on_cpu(1).is_none());
        assert!(vmi.read_proc(bytes).is_none());

        let active = vmi.active_processes();
        assert!(active.iter().any(|p| p.pid == 200 && p.comm == "<unnamed>"));
        assert!(
            active
                .iter()
                .any(|p| p.pid == 201 && p.comm == "\\x01\\x1bfoo")
        );
    }
}

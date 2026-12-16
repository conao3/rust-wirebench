//! Base Linux 7.x live-RAM snapshot (`.ukram`) cache for fast multi-node test startup.
//!
//! Boots a single clean Alpine Linux 7.x VM with a dummy `eth0` [`NetDevice`] (so the Linux
//! `wasm_net` driver probes and creates `eth0` during boot), captures a [`RamSnapshot`] via
//! `unkernel`'s `wasm_snapshot_point`, caches it in memory (`OnceLock`) AND atomically on disk
//! under `~/.cache/unkernel-rs/wirebench/snapshots/`, and lets every test node restore via
//! `RamSnapshot::restore_with_options` with its own fresh [`crate::fabric::FabricPort`].

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use unkernel_rs::{
    DEFAULT_UNKERNEL_VERSION, ExecOptions, NetDevice, NetDeviceFactory, RamSnapshot, Vm, VmConfig,
    default_cache_dir,
};

/// Bump whenever the base snapshot image contents or ABI assumptions change.
const SNAPSHOT_SCHEMA: &str = "wirebench-v2-uk0.12";

/// Boot-time MAC programmed into `eth0` inside the cached base snapshot.
pub const SNAPSHOT_BASE_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];

/// Key identifying a cached base snapshot configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotKey {
    pub distro: String,
    pub memory_mib: u32,
    pub cpus: u32,
    pub unkernel_version: String,
    pub cache_dir: Option<PathBuf>,
}

impl SnapshotKey {
    pub fn filename(&self) -> String {
        format!(
            "{SNAPSHOT_SCHEMA}-{}-{}-mem{}-cpu{}.ukram",
            sanitize(&self.unkernel_version),
            sanitize(&self.distro),
            self.memory_mib,
            self.cpus,
        )
    }

    pub fn path(&self) -> PathBuf {
        let base = self
            .cache_dir
            .clone()
            .unwrap_or_else(default_cache_dir)
            .join("wirebench")
            .join("snapshots");
        base.join(self.filename())
    }
}

/// Telemetry returned when acquiring a base snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotAcquireInfo {
    pub origin: SnapshotOrigin,
    pub elapsed_ms: u64,
    pub path: PathBuf,
    pub compressed_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotOrigin {
    MemoryCache,
    DiskCache,
    BuiltFresh,
}

static MEM_CACHE: OnceLock<Mutex<HashMap<SnapshotKey, Arc<RamSnapshot>>>> = OnceLock::new();

fn mem_cache() -> &'static Mutex<HashMap<SnapshotKey, Arc<RamSnapshot>>> {
    MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Dummy `NetDevice` used strictly during base-snapshot creation so the Linux kernel initializes
/// `eth0` during boot without transmitting frames anywhere.
struct BootstrapNetDevice;

impl NetDevice for BootstrapNetDevice {
    fn mac(&self) -> [u8; 6] {
        SNAPSHOT_BASE_MAC
    }

    fn rx_len(&self) -> usize {
        0
    }

    fn recv_frame(&self) -> Option<Vec<u8>> {
        None
    }

    fn send_frame(&self, _frame: &[u8]) {}

    fn shutdown(&self) {}
}

/// Obtain a cached base [`RamSnapshot`] (with `eth0` initialized and idle) for fast node restores.
pub fn acquire_base_snapshot(
    distro: &str,
    memory_mib: u32,
    cpus: u32,
    cache_dir: Option<&Path>,
    offline: bool,
    rebuild: bool,
) -> Result<(Arc<RamSnapshot>, SnapshotAcquireInfo)> {
    let t0 = Instant::now();
    let key = SnapshotKey {
        distro: distro.to_string(),
        memory_mib,
        cpus,
        unkernel_version: DEFAULT_UNKERNEL_VERSION.to_string(),
        cache_dir: cache_dir.map(Path::to_path_buf),
    };
    let path = key.path();

    // 1. Process-local in-memory cache (0 ms!)
    if !rebuild && let Some(snap) = mem_cache().lock().unwrap().get(&key).cloned() {
        return Ok((
            snap,
            SnapshotAcquireInfo {
                origin: SnapshotOrigin::MemoryCache,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                path,
                compressed_bytes: None,
            },
        ));
    }

    let preload_cfg = make_base_vm_config(&key, offline);
    Vm::preload(&preload_cfg).map_err(|e| anyhow!("preload unkernel artifacts: {e}"))?;
    let offline_cfg = VmConfig {
        offline: true,
        ..preload_cfg
    };

    // 2. Disk `.ukram` cache (~15-30 ms load, skips Linux boot across cargo test runs!)
    if !rebuild && path.is_file() {
        match RamSnapshot::load_with_config(&path, &offline_cfg) {
            Ok(snap) => {
                let size = fs::metadata(&path).ok().map(|m| m.len());
                let arc = Arc::new(snap);
                mem_cache().lock().unwrap().insert(key, Arc::clone(&arc));
                return Ok((
                    arc,
                    SnapshotAcquireInfo {
                        origin: SnapshotOrigin::DiskCache,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        path,
                        compressed_bytes: size,
                    },
                ));
            }
            Err(_) => {
                // Corrupt or stale snapshot — rebuild cleanly below
                let _ = fs::remove_file(&path);
            }
        }
    }

    // 3. Cold-boot one clean VM with BootstrapNetDevice so `eth0` is probed, then snapshot RAM.
    let mut boot_cfg = offline_cfg;
    boot_cfg.net_device = Some(NetDeviceFactory::new(|_irq| {
        Ok(Arc::new(BootstrapNetDevice))
    }));

    let vm = Vm::boot(boot_cfg).map_err(|e| anyhow!("cold boot base VM for snapshot: {e}"))?;

    // Bring loopback up and leave eth0 down/clean so every restored node starts identically.
    let mut prep = ExecOptions::shell(
        "ip link set lo up 2>/dev/null || true; \
         ip link set eth0 down 2>/dev/null || true; \
         ip addr flush dev eth0 2>/dev/null || true; \
         mkdir -p /wirebench/bin /tmp/wirebench",
    );
    prep.user = Some("root".to_string());
    prep.timeout_ms = Some(10_000);
    let prep_res = vm
        .exec(&prep)
        .map_err(|e| anyhow!("prepare base VM before snapshot: {e}"))?;
    if prep_res.exit_code != Some(0) {
        vm.shutdown();
        anyhow::bail!(
            "base VM prep failed (exit={:?}): {}",
            prep_res.exit_code,
            prep_res.stderr_lossy()
        );
    }

    let snap = vm
        .ram_snapshot()
        .map_err(|e| anyhow!("capture base VM RAM snapshot: {e}"))?;
    vm.shutdown();

    // Save atomically via PID-scoped temp file + rename so concurrent test processes never race.
    let saved_bytes = save_atomic(&snap, &path).ok();
    let arc = Arc::new(snap);
    mem_cache().lock().unwrap().insert(key, Arc::clone(&arc));

    Ok((
        arc,
        SnapshotAcquireInfo {
            origin: SnapshotOrigin::BuiltFresh,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            path,
            compressed_bytes: saved_bytes,
        },
    ))
}

/// Remove all cached `wirebench` `.ukram` snapshots from disk and memory.
pub fn clear_snapshot_cache(cache_dir: Option<&Path>) -> Result<usize> {
    mem_cache().lock().unwrap().clear();
    let dir = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_cache_dir)
        .join("wirebench")
        .join("snapshots");
    if !dir.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        if entry.path().extension().and_then(|s| s.to_str()) == Some("ukram") {
            let _ = fs::remove_file(entry.path());
            removed += 1;
        }
    }
    Ok(removed)
}

pub fn make_base_vm_config(key: &SnapshotKey, offline: bool) -> VmConfig {
    VmConfig {
        memory_mib: key.memory_mib,
        cpus: key.cpus,
        distro: Some(key.distro.clone()),
        cache_dir: key.cache_dir.clone(),
        unkernel_version: key.unkernel_version.clone(),
        offline,
        vm_timeout: Some(Duration::from_secs(120)),
        ..VmConfig::default()
    }
}

fn save_atomic(snap: &RamSnapshot, path: &Path) -> Result<u64> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "ukram.tmp.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    snap.save(&tmp)
        .map_err(|e| anyhow!("save RAM snapshot to {}: {e}", tmp.display()))?;
    let size = fs::metadata(&tmp)?.len();
    fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(size)
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

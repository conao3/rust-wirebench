//! Base Linux 7.x live-RAM snapshot (`.ukram`) cache for fast multi-node test startup.
//!
//! Boots a single clean Alpine Linux 7.x VM with a dummy `eth0` [`NetDevice`] (so the Linux
//! `wasm_net` driver probes and creates `eth0` during boot), captures a [`RamSnapshot`] via
//! `unkernel`'s `wasm_snapshot_point`, caches it in memory (`OnceLock`) AND atomically on disk
//! under `~/.cache/unkernel-rs/wirebench/snapshots/`, and lets every test node restore via
//! `RamSnapshot::restore_with_options` with its own fresh fabric port.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use unkernel_rs::{
    DEFAULT_UNKERNEL_VERSION, ExecOptions, NetDevice, NetDeviceFactory, RamSnapshot, Vm, VmConfig,
    default_cache_dir,
};

/// Bump whenever the base snapshot image contents or ABI assumptions change.
const SNAPSHOT_SCHEMA: &str = "wirebench-v2-uk0.13";

/// Boot-time MAC programmed into `eth0` inside the cached base snapshot.
pub(crate) const SNAPSHOT_BASE_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolve the directory on disk holding cached `wirebench` `.ukram` base snapshots.
pub fn snapshot_dir(cache_dir: Option<&Path>) -> PathBuf {
    cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_cache_dir)
        .join("wirebench")
        .join("snapshots")
}

/// Key identifying a cached base snapshot configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SnapshotKey {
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
        snapshot_dir(self.cache_dir.as_deref()).join(self.filename())
    }

    pub(crate) fn resolved_cache_dir(&self) -> PathBuf {
        self.cache_dir.clone().unwrap_or_else(default_cache_dir)
    }

    pub(crate) fn normalized(&self) -> Self {
        Self {
            distro: self.distro.clone(),
            memory_mib: self.memory_mib,
            cpus: self.cpus,
            unkernel_version: self.unkernel_version.clone(),
            cache_dir: Some(self.resolved_cache_dir()),
        }
    }
}

/// Telemetry returned when acquiring a base snapshot.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SnapshotAcquireInfo {
    pub origin: SnapshotOrigin,
    pub elapsed_ms: u64,
    pub path: PathBuf,
    pub compressed_bytes: Option<u64>,
    /// Why the freshly built snapshot could not be written to `path`. The lab still runs from
    /// the in-memory snapshot, but the next process has to rebuild it.
    pub save_error: Option<String>,
    /// Why an existing on-disk snapshot at `path` was unreadable and therefore deleted and
    /// rebuilt.
    pub discarded_cache: Option<String>,
}

/// Where a base snapshot came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SnapshotOrigin {
    MemoryCache,
    DiskCache,
    BuiltFresh,
}

static MEM_CACHE: OnceLock<Mutex<HashMap<SnapshotKey, Arc<RamSnapshot>>>> = OnceLock::new();
static BUILD_LOCKS: OnceLock<Mutex<HashMap<SnapshotKey, Arc<Mutex<()>>>>> = OnceLock::new();

fn mem_cache() -> &'static Mutex<HashMap<SnapshotKey, Arc<RamSnapshot>>> {
    MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn snapshot_build_lock(norm_key: &SnapshotKey) -> Arc<Mutex<()>> {
    let locks = BUILD_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = locks.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(norm_key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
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

struct VmShutdownGuard(Vm);

impl Drop for VmShutdownGuard {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Load or build the base snapshot for one guest configuration and report where it came from.
///
/// Call this ahead of a test run (as `cargo wirebench cache` does) so the first
/// [`crate::LabBuilder::build`] restores from the on-disk cache instead of cold-booting.
/// `cache_dir: None` uses the default `unkernel-rs` cache directory, `offline` forbids artifact
/// downloads, and `rebuild` ignores any cached snapshot.
pub fn warm_snapshot_cache(
    distro: &str,
    memory_mib: u32,
    cpus: u32,
    cache_dir: Option<&Path>,
    offline: bool,
    rebuild: bool,
) -> Result<SnapshotAcquireInfo> {
    acquire_base_snapshot(distro, memory_mib, cpus, cache_dir, offline, rebuild)
        .map(|(_, info)| info)
}

/// Obtain a cached base [`RamSnapshot`] (with `eth0` initialized and idle) for fast node restores.
pub(crate) fn acquire_base_snapshot(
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
    let norm_key = key.normalized();
    let path = norm_key.path();

    // 1. Fast path: process-local in-memory cache (0 ms)
    if !rebuild
        && let Some(snap) = mem_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&norm_key)
            .cloned()
    {
        return Ok((
            snap,
            SnapshotAcquireInfo {
                origin: SnapshotOrigin::MemoryCache,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                path,
                compressed_bytes: None,
                save_error: None,
                discarded_cache: None,
            },
        ));
    }

    // Serialize base-snapshot loading/building per normalized SnapshotKey across threads.
    let build_lock = snapshot_build_lock(&norm_key);
    let _build_guard = build_lock.lock().unwrap_or_else(|e| e.into_inner());

    if !rebuild
        && let Some(snap) = mem_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&norm_key)
            .cloned()
    {
        return Ok((
            snap,
            SnapshotAcquireInfo {
                origin: SnapshotOrigin::MemoryCache,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                path,
                compressed_bytes: None,
                save_error: None,
                discarded_cache: None,
            },
        ));
    }

    let preload_cfg = make_base_vm_config(&norm_key, offline);
    Vm::preload(&preload_cfg).map_err(|e| anyhow!("preload unkernel artifacts: {e}"))?;
    let offline_cfg = VmConfig {
        offline: true,
        ..preload_cfg
    };

    let mut discarded_cache = None;
    // 2. Disk `.ukram` cache (~15-30 ms load, skips Linux boot across cargo test runs)
    if !rebuild && path.is_file() {
        match RamSnapshot::load_with_config(&path, &offline_cfg) {
            Ok(snap) => {
                let size = fs::metadata(&path).ok().map(|m| m.len());
                let arc = Arc::new(snap);
                mem_cache()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(norm_key, Arc::clone(&arc));
                return Ok((
                    arc,
                    SnapshotAcquireInfo {
                        origin: SnapshotOrigin::DiskCache,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        path,
                        compressed_bytes: size,
                        save_error: None,
                        discarded_cache: None,
                    },
                ));
            }
            Err(err) => {
                // Corrupt or stale snapshot: record the diagnostic and rebuild cleanly below.
                discarded_cache = Some(err.to_string());
                let _ = fs::remove_file(&path);
            }
        }
    }

    // 3. Cold-boot one clean VM with BootstrapNetDevice so `eth0` is probed, then snapshot RAM.
    let mut boot_cfg = offline_cfg;
    boot_cfg.net_device = Some(NetDeviceFactory::new(|_irq| {
        Ok(Arc::new(BootstrapNetDevice))
    }));

    let vm = VmShutdownGuard(
        Vm::boot(boot_cfg).map_err(|e| anyhow!("cold boot base VM for snapshot: {e}"))?,
    );

    // Bring loopback up and leave eth0 down/clean so every restored node starts identically.
    let mut prep = ExecOptions::shell(
        "ip link set lo up 2>/dev/null || true; \
         ip link set eth0 down 2>/dev/null || true; \
         ip addr flush dev eth0 2>/dev/null || true",
    );
    prep.user = Some("root".to_string());
    prep.timeout_ms = Some(10_000);
    let prep_res =
        vm.0.exec(&prep)
            .map_err(|e| anyhow!("prepare base VM before snapshot: {e}"))?;
    if prep_res.exit_code != Some(0) {
        anyhow::bail!(
            "base VM prep failed (exit={:?}): {}",
            prep_res.exit_code,
            prep_res.stderr_lossy()
        );
    }

    let snap =
        vm.0.ram_snapshot()
            .map_err(|e| anyhow!("capture base VM RAM snapshot: {e}"))?;
    drop(vm);

    // Save atomically via temp file + rename so concurrent test processes never race.
    let (saved_bytes, save_error) = match save_atomic(&snap, &path) {
        Ok(size) => (Some(size), None),
        Err(err) => (None, Some(format!("{err:#}"))),
    };
    let arc = Arc::new(snap);
    mem_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(norm_key, Arc::clone(&arc));

    Ok((
        arc,
        SnapshotAcquireInfo {
            origin: SnapshotOrigin::BuiltFresh,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            path,
            compressed_bytes: saved_bytes,
            save_error,
            discarded_cache,
        },
    ))
}

pub(crate) fn is_snapshot_cache_artifact(file_name: &str) -> bool {
    file_name.ends_with(".ukram") || file_name.contains(".ukram.tmp.")
}

/// Remove all cached `wirebench` `.ukram` snapshots (and any stale `.ukram.tmp.*` files)
/// from disk and memory.
///
/// Every file is tried before the first deletion failure is returned. A file that another
/// process removed in the meantime is not a failure.
pub fn clear_snapshot_cache(cache_dir: Option<&Path>) -> Result<usize> {
    {
        let mut cache = mem_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(target) = cache_dir {
            cache.retain(|k, _| k.resolved_cache_dir() != target);
        } else {
            cache.clear();
        }
    }
    let dir = snapshot_dir(cache_dir);
    if !dir.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    let mut first_error = None;
    for entry in fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let is_artifact = path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(is_snapshot_cache_artifact);
        if !is_artifact {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                first_error.get_or_insert_with(|| {
                    anyhow!(e).context(format!("remove {}", path.display()))
                });
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(removed),
    }
}

pub(crate) fn make_base_vm_config(key: &SnapshotKey, offline: bool) -> VmConfig {
    VmConfig {
        memory_mib: key.memory_mib,
        cpus: key.cpus,
        distro: Some(key.distro.clone()),
        cache_dir: Some(key.resolved_cache_dir()),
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
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!(
        "ukram.tmp.{}.{}.{}",
        std::process::id(),
        nanos,
        seq
    ));
    let mut guard = TempFileGuard::new(tmp.clone());
    snap.save(&tmp)
        .map_err(|e| anyhow!("save RAM snapshot to {}: {e}", tmp.display()))?;
    let size = fs::metadata(&tmp)?.len();
    fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    guard.disarm();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_key_normalizes_default_cache_dir_and_sanitizes_filename() {
        let k_none = SnapshotKey {
            distro: "alpine/edge:test".to_string(),
            memory_mib: 128,
            cpus: 1,
            unkernel_version: "0.13.0+custom".to_string(),
            cache_dir: None,
        };
        let k_some = SnapshotKey {
            cache_dir: Some(default_cache_dir()),
            ..k_none.clone()
        };
        assert_eq!(k_none.normalized(), k_some.normalized());
        assert_eq!(k_none.path(), k_some.path());
        assert_eq!(
            k_none.filename(),
            format!("{SNAPSHOT_SCHEMA}-0.13.0_custom-alpine_edge_test-mem128-cpu1.ukram")
        );
    }

    #[test]
    fn clear_snapshot_cache_removes_ukram_and_tmp_artifacts_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = snapshot_dir(Some(tmp.path()));
        fs::create_dir_all(&dir).unwrap();

        let snap_a = dir.join("a.ukram");
        let snap_tmp = dir.join("a.ukram.tmp.1234.99.0");
        let keep_txt = dir.join("notes.txt");
        fs::write(&snap_a, b"snap").unwrap();
        fs::write(&snap_tmp, b"partial").unwrap();
        fs::write(&keep_txt, b"keep").unwrap();

        let removed = clear_snapshot_cache(Some(tmp.path())).unwrap();
        assert_eq!(removed, 2);
        assert!(!snap_a.exists());
        assert!(!snap_tmp.exists());
        assert!(keep_txt.exists());
        assert_eq!(clear_snapshot_cache(Some(tmp.path())).unwrap(), 0);

        // A directory cannot be removed as a file: the failure is reported, the rest still goes.
        let stuck = dir.join("stuck.ukram");
        fs::create_dir(&stuck).unwrap();
        fs::write(&snap_a, b"snap").unwrap();
        let err = clear_snapshot_cache(Some(tmp.path())).unwrap_err();
        assert!(err.to_string().contains("stuck.ukram"), "{err:#}");
        assert!(!snap_a.exists());
        fs::remove_dir(&stuck).unwrap();

        // TempFileGuard removes armed files on drop and preserves disarmed ones
        let armed_path = dir.join("armed.ukram.tmp.1.1.1");
        fs::write(&armed_path, b"x").unwrap();
        drop(TempFileGuard::new(armed_path.clone()));
        assert!(!armed_path.exists());

        let disarmed_path = dir.join("disarmed.ukram.tmp.1.1.2");
        fs::write(&disarmed_path, b"y").unwrap();
        let mut g = TempFileGuard::new(disarmed_path.clone());
        g.disarm();
        drop(g);
        assert!(disarmed_path.exists());
    }
}

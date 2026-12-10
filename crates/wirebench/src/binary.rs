//! Helpers to compile and validate unmodified `aarch64-unknown-linux-musl` Rust binaries
//! for execution inside `wirebench` Linux 7.x guest nodes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, bail};

pub const GUEST_TARGET: &str = "aarch64-unknown-linux-musl";

/// Handle to a compiled `aarch64` Linux ELF binary on the host ready to deploy into guest nodes.
#[derive(Debug, Clone)]
pub struct GuestBinary {
    pub name: String,
    pub host_path: PathBuf,
}

type BuildCacheMap = HashMap<(PathBuf, String, bool), PathBuf>;
static BUILD_CACHE: OnceLock<Mutex<BuildCacheMap>> = OnceLock::new();

impl GuestBinary {
    /// Wrap an already-built `aarch64` Linux ELF binary on disk (verifies ELF header + aarch64 arch).
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let host_path = path.as_ref().to_path_buf();
        validate_aarch64_elf(&host_path)?;
        let name = host_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("app")
            .to_string();
        Ok(Self { name, host_path })
    }

    /// Build a Rust binary crate for `aarch64-unknown-linux-musl` and return its [`GuestBinary`].
    ///
    /// Automatically detects an available cross-linker in priority order:
    /// 1. `cargo-zigbuild` (if installed on `PATH`)
    /// 2. `aarch64-linux-musl-gcc` / `aarch64-unknown-linux-musl-gcc`
    /// 3. Built-in `rust-lld` with `-C link-self-contained=yes` (works for pure-Rust / musl crates
    ///    with zero external C cross-compiler!)
    ///
    /// Results are memoized per process so multiple `#[test]` functions only invoke `cargo` once.
    pub fn cargo_build(manifest_dir: impl AsRef<Path>, bin_name: &str) -> Result<Self> {
        Self::cargo_build_with_profile(manifest_dir, bin_name, false)
    }

    /// Same as [`Self::cargo_build`], allowing `--release` builds.
    pub fn cargo_build_with_profile(
        manifest_dir: impl AsRef<Path>,
        bin_name: &str,
        release: bool,
    ) -> Result<Self> {
        let manifest_dir = std::fs::canonicalize(manifest_dir.as_ref()).with_context(|| {
            format!(
                "canonicalize manifest dir {}",
                manifest_dir.as_ref().display()
            )
        })?;
        let cache = BUILD_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        let cache_key = (manifest_dir.clone(), bin_name.to_string(), release);
        if let Some(cached) = cache.lock().unwrap().get(&cache_key).cloned()
            && cached.is_file()
        {
            return Ok(Self {
                name: bin_name.to_string(),
                host_path: cached,
            });
        }

        let manifest_path = manifest_dir.join("Cargo.toml");
        if !manifest_path.is_file() {
            bail!("Cargo.toml not found in {}", manifest_dir.display());
        }

        let mut cmd = build_cargo_command(&manifest_path, bin_name, release);
        let out = cmd
            .output()
            .with_context(|| format!("failed to execute cargo build for {bin_name}"))?;
        if !out.status.success() {
            bail!(
                "building guest binary {bin_name} ({GUEST_TARGET}) failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }

        let profile_dir = if release { "release" } else { "debug" };
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| manifest_dir.join("target"));
        let host_path = target_dir
            .join(GUEST_TARGET)
            .join(profile_dir)
            .join(bin_name);
        validate_aarch64_elf(&host_path)?;

        cache.lock().unwrap().insert(cache_key, host_path.clone());

        Ok(Self {
            name: bin_name.to_string(),
            host_path,
        })
    }
}

fn build_cargo_command(manifest_path: &Path, bin_name: &str, release: bool) -> Command {
    let profile_args: &[&str] = if release { &["--release"] } else { &[] };

    // 1. Prefer rust-lld self-contained for pure-Rust musl crates (zero external C compiler,
    //    ultra fast, works identically on macOS and Linux when rustup target is installed).
    //    If user explicitly set CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER, honor it.
    if std::env::var_os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER").is_some() {
        let mut cmd = Command::new("cargo");
        cmd.arg("build")
            .arg("--manifest-path")
            .arg(manifest_path)
            .arg("--target")
            .arg(GUEST_TARGET)
            .arg("--bin")
            .arg(bin_name)
            .args(profile_args);
        return cmd;
    }

    // 2. Use cargo-zigbuild if available (handles crates with C dependencies like ring/openssl too)
    if command_exists("cargo-zigbuild") && command_exists("zig") {
        let mut cmd = Command::new("cargo-zigbuild");
        cmd.arg("build")
            .arg("--manifest-path")
            .arg(manifest_path)
            .arg("--target")
            .arg(GUEST_TARGET)
            .arg("--bin")
            .arg(bin_name)
            .args(profile_args);
        return cmd;
    }

    // 3. Fallback to aarch64 musl gcc if present
    for cc in ["aarch64-linux-musl-gcc", "aarch64-unknown-linux-musl-gcc"] {
        if command_exists(cc) {
            let mut cmd = Command::new("cargo");
            cmd.arg("build")
                .arg("--manifest-path")
                .arg(manifest_path)
                .arg("--target")
                .arg(GUEST_TARGET)
                .arg("--bin")
                .arg(bin_name)
                .args(profile_args)
                .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", cc);
            return cmd;
        }
    }

    // 4. Fallback to built-in rust-lld + link-self-contained=yes (pure-Rust static musl)
    let mut cmd = Command::new("cargo");
    cmd.arg("build")
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("--target")
        .arg(GUEST_TARGET)
        .arg("--bin")
        .arg(bin_name)
        .args(profile_args)
        .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
        .env(
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
            "-C target-feature=+crt-static -C link-self-contained=yes",
        );
    cmd
}

fn command_exists(name: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
        .status()
        .is_ok_and(|s| s.success())
}

/// Validate that `path` is a 64-bit little-endian ELF executable targeting AArch64 (`EM_AARCH64 = 183`).
pub fn validate_aarch64_elf(path: &Path) -> Result<()> {
    let data =
        std::fs::read(path).with_context(|| format!("read guest binary {}", path.display()))?;
    if data.len() < 20 || &data[0..4] != b"\x7fELF" {
        bail!("{} is not an ELF binary", path.display());
    }
    if data[4] != 2 {
        bail!("{} is not a 64-bit ELF binary", path.display());
    }
    let machine = u16::from_le_bytes([data[18], data[19]]);
    if machine != 183 {
        bail!(
            "{} has ELF machine {machine}, expected AArch64 (183); build with --target {GUEST_TARGET}",
            path.display()
        );
    }
    Ok(())
}

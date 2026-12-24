use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use wirebench::binary::command_exists;
use wirebench::{GUEST_TARGET, clear_snapshot_cache, snapshot_dir, warm_snapshot_cache};

#[derive(Debug, Parser)]
#[command(
    name = "cargo-wirebench",
    bin_name = "cargo",
    version,
    about = "Real Linux 7.x network & fault-injection testing toolkit inside cargo test"
)]
struct CargoCli {
    #[command(subcommand)]
    subcommand: CargoSubcommand,
}

#[derive(Debug, Subcommand)]
enum CargoSubcommand {
    /// Manage wirebench caches, check toolchain prerequisites, and run network lab tests
    Wirebench(WirebenchArgs),
}

#[derive(Debug, Parser)]
#[command(
    name = "cargo-wirebench",
    version,
    about = "Manage wirebench caches, check toolchain prerequisites, and run network lab tests"
)]
struct WirebenchArgs {
    #[command(subcommand)]
    command: WirebenchCommand,
}

#[derive(Debug, Subcommand)]
enum WirebenchCommand {
    /// Check Rust aarch64-unknown-linux-musl target, cross-linker, and unkernel-rs cache status
    /// (exits 1 when rustc, the guest target, or every cross-linker is missing)
    Doctor,
    /// Warm or clear the cached Linux 7.x base `.ukram` live-RAM snapshot
    Cache {
        /// Clear cached wirebench snapshots instead of warming
        #[arg(long, conflicts_with = "rebuild")]
        clear: bool,
        /// Force rebuilding the base snapshot even if cached
        #[arg(long)]
        rebuild: bool,
        /// Guest RAM size in MiB (default: 128)
        #[arg(long, default_value_t = 128)]
        memory_mib: u32,
        /// Guest vCPU count (default: 1)
        #[arg(long, default_value_t = 1)]
        cpus: u32,
        /// Distro name (default: alpine)
        #[arg(long, default_value = "alpine")]
        distro: String,
        /// Override unkernel-rs artifact and snapshot cache directory
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Stay strictly offline using pre-cached unkernel-rs artifacts
        #[arg(long)]
        offline: bool,
    },
    /// Run `cargo test` with optional extra guest binary pre-build
    Test {
        /// Optional manifest directory of a guest binary crate to pre-build for aarch64-unknown-linux-musl
        #[arg(long)]
        guest_manifest_dir: Option<PathBuf>,
        /// Binary names to pre-build from `--guest-manifest-dir`
        #[arg(long = "guest-bin", requires = "guest_manifest_dir")]
        guest_bins: Vec<String>,
        /// Extra arguments forwarded directly to `cargo test`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cargo_args: Vec<String>,
    },
}

fn main() -> Result<()> {
    // Support both `cargo wirebench <cmd>` and direct `cargo-wirebench <cmd>` invocation
    let args: Vec<String> = std::env::args().collect();
    let wirebench_args = if args.get(1).map(String::as_str) == Some("wirebench") {
        let parsed = CargoCli::parse();
        let CargoSubcommand::Wirebench(a) = parsed.subcommand;
        a
    } else {
        WirebenchArgs::parse()
    };

    match wirebench_args.command {
        WirebenchCommand::Doctor => cmd_doctor(),
        WirebenchCommand::Cache {
            clear,
            rebuild,
            memory_mib,
            cpus,
            distro,
            cache_dir,
            offline,
        } => cmd_cache(
            clear,
            rebuild,
            memory_mib,
            cpus,
            &distro,
            cache_dir.as_deref(),
            offline,
        ),
        WirebenchCommand::Test {
            guest_manifest_dir,
            guest_bins,
            cargo_args,
        } => cmd_test(guest_manifest_dir, guest_bins, cargo_args),
    }
}

const LINKER_ENV: &str = "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER";

/// Host toolchain facts that decide whether `GuestBinary::cargo_build` can produce a guest binary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Prerequisites {
    rustc: Option<String>,
    has_guest_target: bool,
    has_explicit_linker: bool,
    has_zigbuild: bool,
    has_musl_gcc: bool,
    has_rust_lld: bool,
}

impl Prerequisites {
    fn detect() -> Self {
        let rustc_vv = Command::new("rustc")
            .arg("-vV")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let rustc = rustc_vv
            .as_deref()
            .and_then(|s| s.lines().next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let host_triple = rustc_vv.as_deref().and_then(parse_rustc_host_triple);
        let sysroot = Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
        Self {
            rustc,
            has_guest_target: sysroot
                .as_ref()
                .is_some_and(|sr| sr.join("lib").join("rustlib").join(GUEST_TARGET).exists()),
            has_explicit_linker: std::env::var_os(LINKER_ENV).is_some_and(|v| !v.is_empty()),
            has_zigbuild: command_exists("cargo-zigbuild") && command_exists("zig"),
            has_musl_gcc: command_exists("aarch64-linux-musl-gcc")
                || command_exists("aarch64-unknown-linux-musl-gcc"),
            has_rust_lld: match (sysroot.as_deref(), host_triple) {
                (Some(sr), Some(host)) => {
                    rust_lld_path(sr, host).is_file() || command_exists("rust-lld")
                }
                _ => command_exists("rust-lld"),
            },
        }
    }

    /// Required prerequisites that are absent, each with its remedy. Empty means guest binaries
    /// can be built: `rustc`, the guest target, and at least one of the cross-linkers that
    /// `GuestBinary::cargo_build` selects from.
    fn missing(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.rustc.is_none() {
            missing.push("rustc is not on PATH (install Rust with rustup)".to_string());
        }
        if !self.has_guest_target {
            missing.push(format!(
                "Rust target {GUEST_TARGET} is not installed (run: rustup target add {GUEST_TARGET})"
            ));
        }
        if !(self.has_explicit_linker
            || self.has_zigbuild
            || self.has_musl_gcc
            || self.has_rust_lld)
        {
            missing.push(format!(
                "no cross-linker for {GUEST_TARGET} (install cargo-zigbuild with zig, an aarch64 musl GCC, or a toolchain that ships rust-lld, or set {LINKER_ENV})"
            ));
        }
        missing
    }
}

fn cmd_doctor() -> Result<()> {
    let found = Prerequisites::detect();
    let yes_no = |present: bool| if present { "yes" } else { "no" };
    println!("=== cargo-wirebench doctor ===");
    println!(
        "rustc:            {}",
        found.rustc.as_deref().unwrap_or("NOT FOUND")
    );
    println!(
        "target {GUEST_TARGET}: {}",
        if found.has_guest_target {
            "OK"
        } else {
            "MISSING (run: rustup target add aarch64-unknown-linux-musl)"
        }
    );
    println!(
        "cross-linkers:    {LINKER_ENV}={} cargo-zigbuild={} musl-gcc={} rust-lld={}",
        if found.has_explicit_linker {
            "set"
        } else {
            "unset"
        },
        yes_no(found.has_zigbuild),
        yes_no(found.has_musl_gcc),
        yes_no(found.has_rust_lld),
    );

    let cache_dir = unkernel_rs::default_cache_dir();
    println!("unkernel cache:   {}", cache_dir.display());
    let snap_dir = snapshot_dir(None);
    if snap_dir.is_dir() {
        let count = std::fs::read_dir(&snap_dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ukram"))
                    .count()
            })
            .unwrap_or(0);
        println!(
            "wirebench snapshots: {count} cached in {}",
            snap_dir.display()
        );
    } else {
        println!("wirebench snapshots: none yet (will auto-build on first lab boot)");
    }

    let missing = found.missing();
    if missing.is_empty() {
        println!("result:           OK");
        return Ok(());
    }
    println!("result:           {} problem(s)", missing.len());
    bail!(
        "missing required prerequisites:\n  - {}",
        missing.join("\n  - ")
    );
}

fn parse_rustc_host_triple(rustc_vv: &str) -> Option<&str> {
    rustc_vv
        .lines()
        .find_map(|line| line.strip_prefix("host:").map(str::trim))
        .filter(|s| !s.is_empty())
}

fn rust_lld_path(sysroot: &Path, host_triple: &str) -> PathBuf {
    let bin = if host_triple.contains("windows") {
        "rust-lld.exe"
    } else {
        "rust-lld"
    };
    sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin")
        .join(bin)
}

fn cmd_cache(
    clear: bool,
    rebuild: bool,
    memory_mib: u32,
    cpus: u32,
    distro: &str,
    cache_dir: Option<&Path>,
    offline: bool,
) -> Result<()> {
    if clear {
        let removed = clear_snapshot_cache(cache_dir)?;
        println!("Removed {removed} cached wirebench snapshot(s).");
        return Ok(());
    }
    if memory_mib == 0 || cpus == 0 {
        bail!("--memory-mib and --cpus must be nonzero");
    }
    let info = warm_snapshot_cache(distro, memory_mib, cpus, cache_dir, offline, rebuild)?;
    if let Some(reason) = &info.discarded_cache {
        println!("Discarded unreadable cached snapshot: {reason}");
    }
    println!(
        "Base snapshot ready: origin={:?} elapsed={}ms path={} size={:?}",
        info.origin,
        info.elapsed_ms,
        info.path.display(),
        info.compressed_bytes
    );
    if let Some(reason) = &info.save_error {
        bail!(
            "base snapshot was built but not saved to {}: {reason}",
            info.path.display()
        );
    }
    Ok(())
}

fn validate_test_guest_args(
    guest_manifest_dir: Option<&Path>,
    guest_bins: &[String],
) -> Result<()> {
    if guest_manifest_dir.is_some() && guest_bins.is_empty() {
        bail!("--guest-manifest-dir requires at least one --guest-bin <NAME>");
    }
    Ok(())
}

fn cmd_test(
    guest_manifest_dir: Option<PathBuf>,
    guest_bins: Vec<String>,
    cargo_args: Vec<String>,
) -> Result<()> {
    validate_test_guest_args(guest_manifest_dir.as_deref(), &guest_bins)?;
    if let Some(dir) = guest_manifest_dir {
        for bin in &guest_bins {
            let built = wirebench::GuestBinary::cargo_build(&dir, bin)?;
            println!("Built guest binary {bin}: {}", built.host_path.display());
        }
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let status = Command::new(cargo)
        .arg("test")
        .args(&cargo_args)
        .status()
        .context("failed to execute cargo test")?;
    if !status.success() {
        if let Some(code) = status.code() {
            std::process::exit(code);
        }
        bail!("cargo test terminated by signal: {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    #[test]
    fn clap_definitions_pass_debug_assert_and_support_version() {
        CargoCli::command().debug_assert();
        WirebenchArgs::command().debug_assert();

        let err1 = CargoCli::try_parse_from(["cargo", "wirebench", "--version"]).unwrap_err();
        assert_eq!(err1.kind(), ErrorKind::DisplayVersion);

        let err2 = WirebenchArgs::try_parse_from(["cargo-wirebench", "--version"]).unwrap_err();
        assert_eq!(err2.kind(), ErrorKind::DisplayVersion);
    }

    #[test]
    fn cli_rejects_conflicting_cache_flags_and_orphan_guest_bin() {
        let conflict =
            WirebenchArgs::try_parse_from(["cargo-wirebench", "cache", "--clear", "--rebuild"])
                .unwrap_err();
        assert_eq!(conflict.kind(), ErrorKind::ArgumentConflict);

        let missing_dir =
            WirebenchArgs::try_parse_from(["cargo-wirebench", "test", "--guest-bin", "echo"])
                .unwrap_err();
        assert_eq!(missing_dir.kind(), ErrorKind::MissingRequiredArgument);

        let parsed = WirebenchArgs::try_parse_from([
            "cargo-wirebench",
            "test",
            "--guest-manifest-dir",
            "examples/reconnecting-app",
            "--",
            "--nocapture",
        ])
        .unwrap();
        let WirebenchCommand::Test {
            guest_manifest_dir,
            guest_bins,
            cargo_args,
        } = parsed.command
        else {
            panic!("expected Test subcommand");
        };
        assert!(
            validate_test_guest_args(guest_manifest_dir.as_deref(), &guest_bins)
                .unwrap_err()
                .to_string()
                .contains("--guest-bin")
        );
        assert_eq!(cargo_args, vec!["--nocapture"]);
    }

    #[test]
    fn doctor_requires_rustc_guest_target_and_one_cross_linker() {
        let ready = Prerequisites {
            rustc: Some("rustc 1.100.1".to_string()),
            has_guest_target: true,
            has_rust_lld: true,
            ..Prerequisites::default()
        };
        assert!(ready.missing().is_empty());

        for linker_only in [
            Prerequisites {
                has_explicit_linker: true,
                ..Prerequisites::default()
            },
            Prerequisites {
                has_zigbuild: true,
                ..Prerequisites::default()
            },
            Prerequisites {
                has_musl_gcc: true,
                ..Prerequisites::default()
            },
        ] {
            let missing = linker_only.missing();
            assert_eq!(missing.len(), 2, "{missing:?}");
            assert!(missing[0].contains("rustc is not on PATH"));
            assert!(missing[1].contains("rustup target add aarch64-unknown-linux-musl"));
        }

        let no_linker = Prerequisites {
            has_rust_lld: false,
            ..ready.clone()
        };
        let missing = no_linker.missing();
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(missing[0].contains("no cross-linker"));
        assert!(missing[0].contains(LINKER_ENV));

        assert_eq!(Prerequisites::default().missing().len(), 3);
    }

    #[test]
    fn cache_parses_extended_flags_and_rustc_host_detection_handles_windows() {
        let parsed = WirebenchArgs::try_parse_from([
            "cargo-wirebench",
            "cache",
            "--rebuild",
            "--memory-mib",
            "256",
            "--cpus",
            "2",
            "--distro",
            "alpine",
            "--cache-dir",
            "/tmp/wb-cache",
            "--offline",
        ])
        .unwrap();
        match parsed.command {
            WirebenchCommand::Cache {
                clear,
                rebuild,
                memory_mib,
                cpus,
                distro,
                cache_dir,
                offline,
            } => {
                assert!(!clear);
                assert!(rebuild);
                assert_eq!(memory_mib, 256);
                assert_eq!(cpus, 2);
                assert_eq!(distro, "alpine");
                assert_eq!(cache_dir, Some(PathBuf::from("/tmp/wb-cache")));
                assert!(offline);
            }
            _ => panic!("expected Cache"),
        }

        let vv = "rustc 1.100.1 (20ddd0171 2026-11-25)\nbinary: rustc\nhost: x86_64-pc-windows-msvc\nrelease: 1.100.1\n";
        let host = parse_rustc_host_triple(vv).unwrap();
        assert_eq!(host, "x86_64-pc-windows-msvc");
        assert!(
            rust_lld_path(Path::new("/sysroot"), host)
                .ends_with("lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe")
        );
        assert!(
            rust_lld_path(Path::new("/sysroot"), "aarch64-apple-darwin")
                .ends_with("lib/rustlib/aarch64-apple-darwin/bin/rust-lld")
        );
    }
}

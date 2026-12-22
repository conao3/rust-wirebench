use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use wirebench::binary::command_exists;
use wirebench::snapshot::snapshot_dir;
use wirebench::{GUEST_TARGET, clear_snapshot_cache};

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

fn cmd_doctor() -> Result<()> {
    println!("=== cargo-wirebench doctor ===");
    let rustc_vv = Command::new("rustc")
        .arg("-vV")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let rustc_v = rustc_vv
        .as_deref()
        .and_then(|s| s.lines().next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("NOT FOUND");
    println!("rustc:            {rustc_v}");

    let host_triple = rustc_vv.as_deref().and_then(parse_rustc_host_triple);
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
    let has_musl_target = sysroot
        .as_ref()
        .is_some_and(|sr| sr.join("lib").join("rustlib").join(GUEST_TARGET).exists());
    println!(
        "target {GUEST_TARGET}: {}",
        if has_musl_target {
            "OK"
        } else {
            "MISSING (run: rustup target add aarch64-unknown-linux-musl)"
        }
    );

    let has_zigbuild = command_exists("cargo-zigbuild") && command_exists("zig");
    let has_musl_gcc = command_exists("aarch64-linux-musl-gcc")
        || command_exists("aarch64-unknown-linux-musl-gcc");
    let has_rust_lld = match (sysroot.as_deref(), host_triple) {
        (Some(sr), Some(host)) => rust_lld_path(sr, host).is_file() || command_exists("rust-lld"),
        _ => command_exists("rust-lld"),
    };
    println!(
        "cross-linkers:    cargo-zigbuild={} musl-gcc={} rust-lld={}",
        if has_zigbuild { "yes" } else { "no" },
        if has_musl_gcc { "yes" } else { "no" },
        if has_rust_lld { "yes" } else { "no" },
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
    Ok(())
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
    let (_, info) = wirebench::snapshot::acquire_base_snapshot(
        distro, memory_mib, cpus, cache_dir, offline, rebuild,
    )?;
    println!(
        "Base snapshot ready: origin={:?} elapsed={}ms path={} size={:?}",
        info.origin,
        info.elapsed_ms,
        info.path.display(),
        info.compressed_bytes
    );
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

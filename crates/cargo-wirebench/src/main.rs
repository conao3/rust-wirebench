use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use wirebench::{GUEST_TARGET, clear_snapshot_cache};

#[derive(Parser)]
#[command(
    name = "cargo-wirebench",
    bin_name = "cargo",
    about = "Real Linux 7.x network & fault-injection testing toolkit inside cargo test"
)]
struct CargoCli {
    #[command(subcommand)]
    subcommand: CargoSubcommand,
}

#[derive(Subcommand)]
enum CargoSubcommand {
    /// Manage wirebench caches, check toolchain prerequisites, and run network lab tests
    Wirebench(WirebenchArgs),
}

#[derive(Parser)]
struct WirebenchArgs {
    #[command(subcommand)]
    command: WirebenchCommand,
}

#[derive(Subcommand)]
enum WirebenchCommand {
    /// Check Rust aarch64-unknown-linux-musl target, cross-linker, and unkernel-rs cache status
    Doctor,
    /// Warm or clear the cached Linux 7.x base `.ukram` live-RAM snapshot
    Cache {
        /// Clear cached wirebench snapshots instead of warming
        #[arg(long)]
        clear: bool,
        /// Force rebuilding the base snapshot even if cached
        #[arg(long)]
        rebuild: bool,
        /// Guest RAM size in MiB (default: 128)
        #[arg(long, default_value_t = 128)]
        memory_mib: u32,
        /// Distro name (default: alpine)
        #[arg(long, default_value = "alpine")]
        distro: String,
    },
    /// Run `cargo test` with optional extra guest binary pre-build
    Test {
        /// Optional manifest directory of a guest binary crate to pre-build for aarch64-unknown-linux-musl
        #[arg(long)]
        guest_manifest_dir: Option<PathBuf>,
        /// Binary names to pre-build from `--guest-manifest-dir`
        #[arg(long = "guest-bin")]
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
            distro,
        } => cmd_cache(clear, rebuild, memory_mib, &distro),
        WirebenchCommand::Test {
            guest_manifest_dir,
            guest_bins,
            cargo_args,
        } => cmd_test(guest_manifest_dir, guest_bins, cargo_args),
    }
}

fn cmd_doctor() -> Result<()> {
    println!("=== cargo-wirebench doctor ===");
    let rustc_v = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "NOT FOUND".to_string());
    println!("rustc:            {rustc_v}");

    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
    let has_musl_target = sysroot
        .as_ref()
        .is_some_and(|sr| sr.join("lib/rustlib").join(GUEST_TARGET).exists());
    println!(
        "target {GUEST_TARGET}: {}",
        if has_musl_target {
            "OK"
        } else {
            "MISSING (run: rustup target add aarch64-unknown-linux-musl)"
        }
    );

    let has_zigbuild = cmd_exists("cargo-zigbuild") && cmd_exists("zig");
    let has_musl_gcc =
        cmd_exists("aarch64-linux-musl-gcc") || cmd_exists("aarch64-unknown-linux-musl-gcc");
    let has_rust_lld = sysroot.as_ref().is_some_and(|sr| {
        sr.join("lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld")
            .exists()
            || sr
                .join("lib/rustlib/aarch64-apple-darwin/bin/rust-lld")
                .exists()
            || sr
                .join("lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld")
                .exists()
    });
    println!(
        "cross-linkers:    cargo-zigbuild={} musl-gcc={} rust-lld={}",
        if has_zigbuild { "yes" } else { "no" },
        if has_musl_gcc { "yes" } else { "no" },
        if has_rust_lld { "yes" } else { "no" },
    );

    let cache_dir = unkernel_rs::default_cache_dir();
    println!("unkernel cache:   {}", cache_dir.display());
    let snap_dir = cache_dir.join("wirebench").join("snapshots");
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

fn cmd_cache(clear: bool, rebuild: bool, memory_mib: u32, distro: &str) -> Result<()> {
    if clear {
        let removed = clear_snapshot_cache(None)?;
        println!("Removed {removed} cached wirebench snapshot(s).");
        return Ok(());
    }
    let (_, info) =
        wirebench::snapshot::acquire_base_snapshot(distro, memory_mib, 1, None, false, rebuild)?;
    println!(
        "Base snapshot ready: origin={:?} elapsed={}ms path={} size={:?}",
        info.origin,
        info.elapsed_ms,
        info.path.display(),
        info.compressed_bytes
    );
    Ok(())
}

fn cmd_test(
    guest_manifest_dir: Option<PathBuf>,
    guest_bins: Vec<String>,
    cargo_args: Vec<String>,
) -> Result<()> {
    if let Some(dir) = guest_manifest_dir {
        for bin in &guest_bins {
            let built = wirebench::GuestBinary::cargo_build(&dir, bin)?;
            println!("Built guest binary {bin}: {}", built.host_path.display());
        }
    }
    let status = Command::new("cargo")
        .arg("test")
        .args(&cargo_args)
        .status()
        .context("failed to execute cargo test")?;
    if !status.success() {
        bail!("cargo test exited with {status}");
    }
    Ok(())
}

fn cmd_exists(name: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
        .status()
        .is_ok_and(|s| s.success())
}

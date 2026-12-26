//! Helpers to compile and validate unmodified `aarch64-unknown-linux-musl` Rust binaries
//! for execution inside `wirebench` Linux 7.x guest nodes.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result, bail};

pub const GUEST_TARGET: &str = "aarch64-unknown-linux-musl";

const LINKER_ENV: &str = "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER";

const RUST_LLD_SELF_CONTAINED_FLAGS: &str =
    "-C target-feature=+crt-static -C link-self-contained=yes";

/// Handle to a compiled `aarch64` Linux ELF binary on the host ready to deploy into guest nodes.
#[derive(Debug, Clone)]
pub struct GuestBinary {
    pub name: String,
    pub host_path: PathBuf,
}

type BuildKey = (PathBuf, String, bool);
type BuildCacheMap = HashMap<BuildKey, PathBuf>;
type BuildLockMap = HashMap<BuildKey, Arc<Mutex<()>>>;

static BUILD_CACHE: OnceLock<Mutex<BuildCacheMap>> = OnceLock::new();
static BUILD_LOCKS: OnceLock<Mutex<BuildLockMap>> = OnceLock::new();

fn build_cache() -> &'static Mutex<BuildCacheMap> {
    BUILD_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_key_lock(key: &BuildKey) -> Arc<Mutex<()>> {
    let locks = BUILD_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = locks.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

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
    /// Selects a cross-linker in priority order:
    /// 1. `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER` when set to a non-empty value
    /// 2. `cargo-zigbuild` (when both `cargo-zigbuild` and `zig` are available on `PATH`)
    /// 3. `aarch64-linux-musl-gcc` or `aarch64-unknown-linux-musl-gcc` on `PATH`
    /// 4. Built-in `rust-lld` with `-C target-feature=+crt-static -C link-self-contained=yes`
    ///    (works for pure-Rust static musl crates without an external C cross-compiler)
    ///
    /// Results are memoized per process and serialized per `(manifest_dir, bin_name, release)` key
    /// so concurrent `#[test]` threads only invoke `cargo` once per binary.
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
        let cache = build_cache();
        let cache_key = (manifest_dir.clone(), bin_name.to_string(), release);
        if let Some(cached) = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cache_key)
            .cloned()
            && cached.is_file()
        {
            return Ok(Self {
                name: bin_name.to_string(),
                host_path: cached,
            });
        }

        let key_lock = build_key_lock(&cache_key);
        let _build_guard = key_lock.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(cached) = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cache_key)
            .cloned()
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

        let explicit_linker = std::env::var_os(LINKER_ENV);
        let mut cmd = build_cargo_command(
            &manifest_path,
            bin_name,
            release,
            explicit_linker.as_deref(),
        );
        let out = cmd
            .output()
            .with_context(|| format!("failed to execute cargo build for {bin_name}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            bail!(
                "building guest binary {bin_name} ({GUEST_TARGET}) failed:\nstdout:\n{}\nstderr:\n{}",
                stdout,
                String::from_utf8_lossy(&out.stderr),
            );
        }

        let host_path = parse_built_executable(&stdout, bin_name).ok_or_else(|| {
            anyhow::anyhow!(
                "cargo build succeeded for {bin_name}, but emitted no executable artifact path"
            )
        })?;
        validate_aarch64_elf(&host_path)?;

        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cache_key, host_path.clone());

        Ok(Self {
            name: bin_name.to_string(),
            host_path,
        })
    }
}

fn base_build_command(
    program: impl AsRef<OsStr>,
    manifest_path: &Path,
    bin_name: &str,
    release: bool,
) -> Command {
    let mut cmd = Command::new(program);
    cmd.arg("build")
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("--target")
        .arg(GUEST_TARGET)
        .arg("--bin")
        .arg(bin_name)
        .arg("--message-format=json-render-diagnostics");
    if release {
        cmd.arg("--release");
    }
    // Strip host-target RUSTFLAGS (such as -C target-cpu=native) so guest cross-builds stay clean.
    cmd.env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    cmd
}

fn cargo_program() -> OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"))
}

fn build_cargo_command(
    manifest_path: &Path,
    bin_name: &str,
    release: bool,
    explicit_linker: Option<&OsStr>,
) -> Command {
    // 1. Honor explicit CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER when set by the caller.
    //    An empty value counts as unset, as in `cargo wirebench doctor`.
    if explicit_linker.is_some_and(|v| !v.is_empty()) {
        return base_build_command(cargo_program(), manifest_path, bin_name, release);
    }

    // 2. Use cargo-zigbuild when both cargo-zigbuild and zig are available on PATH.
    if command_exists("cargo-zigbuild") && command_exists("zig") {
        let mut cmd = base_build_command("cargo-zigbuild", manifest_path, bin_name, release);
        cmd.env_remove(LINKER_ENV);
        return cmd;
    }

    // 3. Fall back to an external aarch64 musl GCC cross-compiler if present on PATH.
    for cc in ["aarch64-linux-musl-gcc", "aarch64-unknown-linux-musl-gcc"] {
        if command_exists(cc) {
            let mut cmd = base_build_command(cargo_program(), manifest_path, bin_name, release);
            cmd.env(LINKER_ENV, cc);
            return cmd;
        }
    }

    // 4. Fall back to built-in rust-lld with self-contained musl CRT objects.
    let mut cmd = base_build_command(cargo_program(), manifest_path, bin_name, release);
    let target_rustflags =
        match std::env::var("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS").ok() {
            Some(existing) if !existing.trim().is_empty() => {
                format!("{} {RUST_LLD_SELF_CONTAINED_FLAGS}", existing.trim())
            }
            _ => RUST_LLD_SELF_CONTAINED_FLAGS.to_string(),
        };
    cmd.env(LINKER_ENV, "rust-lld").env(
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
        target_rustflags,
    );
    cmd
}

/// Check whether an executable named `name` exists on the current process `PATH`.
pub fn command_exists(name: &str) -> bool {
    let path_var = std::env::var_os("PATH");
    let pathext_var = std::env::var_os("PATHEXT");
    command_exists_with_env(name, path_var.as_deref(), pathext_var.as_deref())
}

pub(crate) fn command_exists_with_env(
    name: &str,
    path_var: Option<&OsStr>,
    pathext_var: Option<&OsStr>,
) -> bool {
    if name.is_empty() {
        return false;
    }
    let candidate = Path::new(name);
    if candidate.components().count() > 1 {
        return candidate_matches_executable(candidate, pathext_var);
    }
    let Some(paths) = path_var else {
        return false;
    };
    std::env::split_paths(paths)
        .any(|dir| candidate_matches_executable(&dir.join(name), pathext_var))
}

fn candidate_matches_executable(base: &Path, pathext_var: Option<&OsStr>) -> bool {
    if cfg!(windows) {
        if base.extension().is_some() && is_executable_file(base) {
            return true;
        }
        let pathext = pathext_var
            .and_then(|s| s.to_str())
            .unwrap_or(".COM;.EXE;.BAT;.CMD");
        for ext in pathext.split(';').filter(|e| !e.is_empty()) {
            let trimmed = ext.trim_start_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            let mut with_ext = base.as_os_str().to_os_string();
            with_ext.push(".");
            with_ext.push(trimmed);
            if is_executable_file(Path::new(&with_ext)) {
                return true;
            }
        }
        is_executable_file(base)
    } else {
        is_executable_file(base)
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Validate that `path` is a 64-bit little-endian ELF executable (`ET_EXEC` or `ET_DYN`)
/// targeting AArch64 (`EM_AARCH64 = 183`), reading only the 64-byte ELF header.
pub fn validate_aarch64_elf(path: &Path) -> Result<()> {
    let file = File::open(path).with_context(|| format!("open guest binary {}", path.display()))?;
    let mut header = Vec::with_capacity(64);
    file.take(64)
        .read_to_end(&mut header)
        .with_context(|| format!("read ELF header from {}", path.display()))?;
    if header.len() < 64 || &header[0..4] != b"\x7fELF" {
        bail!("{} is not a valid 64-byte ELF binary", path.display());
    }
    if header[4] != 2 {
        bail!("{} is not a 64-bit ELF binary", path.display());
    }
    if header[5] != 1 {
        bail!("{} is not a little-endian ELF binary", path.display());
    }
    let e_type = u16::from_le_bytes([header[16], header[17]]);
    if !matches!(e_type, 2 | 3) {
        bail!(
            "{} has ELF type {e_type}, expected executable (ET_EXEC=2 or ET_DYN=3)",
            path.display()
        );
    }
    let machine = u16::from_le_bytes([header[18], header[19]]);
    if machine != 183 {
        bail!(
            "{} has ELF machine {machine}, expected AArch64 (183); build with --target {GUEST_TARGET}",
            path.display()
        );
    }
    Ok(())
}

fn parse_built_executable(cargo_stdout: &str, bin_name: &str) -> Option<PathBuf> {
    let mut found = None;
    for line in cargo_stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Some(val) = JsonParser::new(trimmed).parse_value() else {
            continue;
        };
        if val.get_str("reason") != Some("compiler-artifact") {
            continue;
        }
        let Some(target) = val.get("target") else {
            continue;
        };
        if target.get_str("name") != Some(bin_name) {
            continue;
        }
        let is_bin = target
            .get_array("kind")
            .is_some_and(|kinds| kinds.iter().any(|k| k.as_str() == Some("bin")));
        if !is_bin {
            continue;
        }
        if let Some(exec) = val.get_str("executable") {
            found = Some(PathBuf::from(exec));
        }
    }
    found
}

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool,
    Number,
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    fn get_array(&self, key: &str) -> Option<&[JsonVal]> {
        match self.get(key)? {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Option<JsonVal> {
        match self.peek()? {
            b'"' => self.parse_string().map(JsonVal::Str),
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b't' => self.consume_literal(b"true").then_some(JsonVal::Bool),
            b'f' => self.consume_literal(b"false").then_some(JsonVal::Bool),
            b'n' => self.consume_literal(b"null").then_some(JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_number(&mut self) -> Option<JsonVal> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        (self.pos > start).then_some(JsonVal::Number)
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.parse_hex4()?;
                            if (0xd800..=0xdbff).contains(&hi) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return None;
                                }
                                self.pos += 2;
                                let lo = self.parse_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&lo) {
                                    return None;
                                }
                                let cp =
                                    0x10000 + (((hi as u32 - 0xd800) << 10) | (lo as u32 - 0xdc00));
                                out.push(char::from_u32(cp)?);
                            } else {
                                out.push(char::from_u32(hi as u32)?);
                            }
                        }
                        _ => return None,
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && !matches!(self.bytes[self.pos], b'"' | b'\\')
                    {
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
                    out.push_str(chunk);
                }
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let hex = std::str::from_utf8(slice).ok()?;
        let val = u16::from_str_radix(hex, 16).ok()?;
        self.pos += 4;
        Some(val)
    }

    fn parse_array(&mut self) -> Option<JsonVal> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'[') {
            return None;
        }
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek()? == b']' {
            self.pos += 1;
            return Some(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonVal::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<JsonVal> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'{') {
            return None;
        }
        self.pos += 1;
        let mut entries = Vec::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(JsonVal::Object(entries));
        }
        loop {
            let key = self.parse_string()?;
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonVal::Object(entries));
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_aarch64_elf_header(e_type: u16) -> [u8; 64] {
        let mut hdr = [0u8; 64];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = 2; // ELFCLASS64
        hdr[5] = 1; // ELFDATA2LSB
        hdr[6] = 1; // EV_CURRENT
        hdr[16..18].copy_from_slice(&e_type.to_le_bytes());
        hdr[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        hdr
    }

    #[test]
    fn validate_aarch64_elf_accepts_exec_and_dyn_and_rejects_invalid_headers() {
        let dir = tempfile::tempdir().unwrap();

        for (name, e_type) in [("exec", 2u16), ("pie", 3u16)] {
            let p = dir.path().join(name);
            std::fs::write(&p, valid_aarch64_elf_header(e_type)).unwrap();
            validate_aarch64_elf(&p).unwrap();
        }

        let short = dir.path().join("short");
        std::fs::write(&short, &valid_aarch64_elf_header(2)[..63]).unwrap();
        assert!(validate_aarch64_elf(&short).is_err());

        let mut elf32 = valid_aarch64_elf_header(2);
        elf32[4] = 1;
        let p32 = dir.path().join("elf32");
        std::fs::write(&p32, elf32).unwrap();
        assert!(
            validate_aarch64_elf(&p32)
                .unwrap_err()
                .to_string()
                .contains("64-bit")
        );

        let mut big_endian = valid_aarch64_elf_header(2);
        big_endian[5] = 2;
        let pbe = dir.path().join("be");
        std::fs::write(&pbe, big_endian).unwrap();
        assert!(
            validate_aarch64_elf(&pbe)
                .unwrap_err()
                .to_string()
                .contains("little-endian")
        );

        let rel = valid_aarch64_elf_header(1); // ET_REL
        let prel = dir.path().join("rel.o");
        std::fs::write(&prel, rel).unwrap();
        assert!(
            validate_aarch64_elf(&prel)
                .unwrap_err()
                .to_string()
                .contains("ELF type 1")
        );

        let mut x86_64 = valid_aarch64_elf_header(2);
        x86_64[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        let px86 = dir.path().join("x86");
        std::fs::write(&px86, x86_64).unwrap();
        assert!(
            validate_aarch64_elf(&px86)
                .unwrap_err()
                .to_string()
                .contains("ELF machine 62")
        );
    }

    #[test]
    fn command_exists_with_env_checks_path_and_permissions() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();

        let non_exec = dir1.path().join("tool-a");
        std::fs::write(&non_exec, b"#!/bin/sh\n").unwrap();

        let exec = dir2.path().join("tool-b");
        std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&exec).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&exec, perms).unwrap();

            let mut no_perms = std::fs::metadata(&non_exec).unwrap().permissions();
            no_perms.set_mode(0o644);
            std::fs::set_permissions(&non_exec, no_perms).unwrap();
        }

        let joined = std::env::join_paths([dir1.path(), dir2.path()]).unwrap();
        assert!(!command_exists_with_env("", Some(&joined), None));
        assert!(command_exists_with_env("tool-b", Some(&joined), None));
        #[cfg(unix)]
        assert!(!command_exists_with_env("tool-a", Some(&joined), None));
        assert!(!command_exists_with_env(
            "missing-tool",
            Some(&joined),
            None
        ));
    }

    #[test]
    fn parse_built_executable_extracts_matching_bin_artifact() {
        let stream = concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"],\"name\":\"helper\"},\"executable\":null}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"other\"},\"executable\":\"/tmp/ws/target/aarch64-unknown-linux-musl/debug/other\"}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"my-app\"},\"executable\":\"/tmp/ws with \\\"quote\\\"/target/aarch64-unknown-linux-musl/debug/my-app\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        let parsed = parse_built_executable(stream, "my-app").unwrap();
        assert_eq!(
            parsed,
            PathBuf::from("/tmp/ws with \"quote\"/target/aarch64-unknown-linux-musl/debug/my-app")
        );
        assert!(parse_built_executable(stream, "helper").is_none());
    }

    #[test]
    fn empty_linker_variable_counts_as_unset() {
        let linker_override = |explicit: Option<&str>| {
            let cmd = build_cargo_command(
                Path::new("Cargo.toml"),
                "app",
                false,
                explicit.map(OsStr::new),
            );
            cmd.get_envs()
                .find(|(key, _)| *key == LINKER_ENV)
                .map(|(_, value)| value.map(OsStr::to_os_string))
        };
        // An explicit linker is inherited untouched. Otherwise the selected cross-linker must
        // replace or remove the variable, so an empty value never reaches cargo.
        assert_eq!(linker_override(Some("my-ld")), None);
        let unset = linker_override(None).expect("linker variable overridden");
        assert!(unset.as_ref().is_none_or(|v| !v.is_empty()));
        assert_eq!(linker_override(Some("")), Some(unset));
    }

    #[test]
    fn cargo_build_resolves_workspace_member_target_directory() {
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("crates").join("mini-guest");
        std::fs::create_dir_all(member.join("src")).unwrap();
        std::fs::write(
            ws.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/mini-guest\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"mini-guest\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(member.join("src").join("main.rs"), "fn main() {}\n").unwrap();

        let built = GuestBinary::cargo_build(&member, "mini-guest").unwrap();
        assert_eq!(built.name, "mini-guest");
        assert!(built.host_path.is_file());
        assert!(!member.join("target").exists());
        validate_aarch64_elf(&built.host_path).unwrap();
    }
}

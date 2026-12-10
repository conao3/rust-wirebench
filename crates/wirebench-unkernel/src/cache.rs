//! Artifact resolution, pinned HTTPS download with SHA-256 verification, native `kwpatch`
//! unpacking, and on-disk AOT compilation caching.

use crate::kwpatch::BundleParts;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use wasmtime::error::Context;
use wasmtime::{Engine, Module, Result, bail, format_err};

mod native;

pub(crate) fn oci_recipe_key(identity: &str) -> Option<ring::hmac::Key> {
    native::key_for(Path::new(&format!("oci-recipe-v2-{identity}")))
}

/// Pinned upstream `unkernel` release verified with this host ABI.
pub const DEFAULT_UNKERNEL_VERSION: &str = "0.3.0-261130-3ef745b";

/// Expected SHA-256 of `unkernel.wasm` for `DEFAULT_UNKERNEL_VERSION`.
pub const DEFAULT_BUNDLE_SHA256: &str =
    "a0a4efd7c0d321fab7fb1d287659550586fc7aad0cd41c645fe0e3f090ba12ab";

/// Expected SHA-256 of the unpacked SMP kernel for `DEFAULT_UNKERNEL_VERSION`.
pub const DEFAULT_SMP_SHA256: &str =
    "c161c121f1fad75a4323f94025ef86c2d343e3248d4a9b0ee198150b3e55ceec";

/// Expected SHA-256 of `alpine.erofs` for `DEFAULT_UNKERNEL_VERSION`.
pub const DEFAULT_ALPINE_SHA256: &str =
    "b7f5c84d35dbcb999a8b59e57928fc3411e5f153d7cbf8422dd8efee60da15af";

/// Expected SHA-256 of `debian.erofs` for `DEFAULT_UNKERNEL_VERSION`.
pub const DEFAULT_DEBIAN_SHA256: &str =
    "3287d779063081d036e1e616ef0b41c601736ad46ad778ad048644a26eaa7450";

const RELEASE_REPO: &str = "pithings/unkernel";
const MAX_BUNDLE_BYTES: u64 = 256 << 20;
const MAX_DISTRO_BYTES: u64 = 4 << 30;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(60);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(HTTP_CONNECT_TIMEOUT)
        .timeout_read(HTTP_READ_TIMEOUT)
        .timeout_write(HTTP_WRITE_TIMEOUT)
        .user_agent("unkernel-rs/0.11")
        .build()
}

fn parse_artifact_base_url(raw: &str) -> Result<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = url::Url::parse(trimmed)
        .with_context(|| format!("invalid UNKERNEL_RS_ARTIFACT_BASE_URL {trimmed:?}"))?;
    match parsed.scheme() {
        "http" | "https" => Ok(Some(trimmed.trim_end_matches('/').to_string())),
        scheme => {
            bail!("UNKERNEL_RS_ARTIFACT_BASE_URL must use http or https scheme (got {scheme:?})")
        }
    }
}

fn artifact_base_url() -> Result<Option<String>> {
    match std::env::var("UNKERNEL_RS_ARTIFACT_BASE_URL") {
        Ok(raw) => parse_artifact_base_url(&raw),
        Err(_) => Ok(None),
    }
}

fn bundle_urls(version: &str, base_override: Option<&str>) -> Vec<String> {
    if let Some(base) = base_override {
        return vec![format!("{base}/v{version}/unkernel.wasm")];
    }
    vec![
        format!("https://cdn.jsdelivr.net/npm/unkernel@{version}/dist/unkernel.wasm"),
        format!("https://unpkg.com/unkernel@{version}/dist/unkernel.wasm"),
    ]
}

fn distro_base_url(version: &str, base_override: Option<&str>) -> String {
    if let Some(base) = base_override {
        return format!("{base}/v{version}/");
    }
    format!("https://github.com/{RELEASE_REPO}/releases/download/v{version}/")
}

fn freebsd_base_url(base_override: Option<&str>) -> String {
    if let Some(base) = base_override {
        return format!("{base}/freebsd/");
    }
    "https://freebsd.deglitch.com/".to_string()
}

fn validate_version(version: &str) -> Result<()> {
    if version.len() > 128
        || !version
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
        || version.contains("..")
        || version.ends_with('.')
    {
        bail!("invalid unkernel version");
    }
    Ok(())
}

fn bundle_pin(version: &str) -> Result<String> {
    if version == DEFAULT_UNKERNEL_VERSION {
        return Ok(DEFAULT_BUNDLE_SHA256.into());
    }
    let pin = std::env::var("UNKERNEL_RS_BUNDLE_SHA256").unwrap_or_default();
    if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(
            "set UNKERNEL_RS_BUNDLE_SHA256 to a trusted SHA-256 for version {version}, or supply a verified local --bundle"
        );
    }
    Ok(pin.to_ascii_lowercase())
}

/// Reuse native code on disk, refresh it, or compile solely from Wasm.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KernelCacheMode {
    Reuse,
    Rebuild,
    MemoryOnly,
}

impl KernelCacheMode {
    pub fn from_options(rebuild: bool, no_disk_cache: bool) -> Self {
        match (no_disk_cache, rebuild) {
            (true, _) => Self::MemoryOnly,
            (false, true) => Self::Rebuild,
            (false, false) => Self::Reuse,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct DistroIndex {
    distros: Vec<DistroEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct DistroEntry {
    name: String,
    file: String,
    size: u64,
    sha256: String,
}

/// Resolved kernel + initrd + cmdline + datadisk template + distro disk ready to boot.
pub struct ResolvedArtifacts {
    pub module: Module,
    pub from_cwasm_cache: bool,
    pub load_ms: u64,
    pub initrd: Vec<u8>,
    pub datadisk_template: Vec<u8>,
    pub cmdline: String,
    pub distro_path: Option<PathBuf>,
    pub(crate) distro_disk: Option<std::sync::Arc<File>>,
    pub cache_dir: PathBuf,
    pub cwasm_path: PathBuf,
}

/// Default cache root (`$UNKERNEL_RS_CACHE_DIR` -> `$XDG_CACHE_HOME/unkernel-rs` -> `~/.cache/unkernel-rs` -> `%LOCALAPPDATA%\unkernel-rs\cache`).
pub fn default_cache_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("UNKERNEL_RS_CACHE_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && Path::new(&xdg).is_absolute()
    {
        return PathBuf::from(xdg).join("unkernel-rs");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".cache").join("unkernel-rs");
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        return PathBuf::from(local_app_data)
            .join("unkernel-rs")
            .join("cache");
    }
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.is_empty()
    {
        return PathBuf::from(profile).join(".cache").join("unkernel-rs");
    }
    std::env::temp_dir().join("unkernel-rs-cache")
}

fn upstream_unkernel_cache_root() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("UNKERNEL_CACHE_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && Path::new(&xdg).is_absolute()
    {
        return Some(PathBuf::from(xdg).join("unkernel"));
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".cache").join("unkernel"))
}

/// A distro image file found in a versioned artifact cache.
pub struct CachedDistroImage {
    pub release: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

/// List distro image files in the configured cache and the upstream fallback cache.
pub fn list_cached_distro_images(cache_root: &Path) -> Result<Vec<CachedDistroImage>> {
    let upstream_root = upstream_unkernel_cache_root().filter(|root| root != cache_root);
    let mut images = Vec::new();
    for root in std::iter::once(cache_root.to_path_buf()).chain(upstream_root) {
        let Some(releases) = read_cache_dir(&root)? else {
            continue;
        };
        for directory in releases {
            let directory = directory?.path();
            let Some(release) = directory
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| name.starts_with('v') && name.len() > 1)
            else {
                continue;
            };
            if !directory.is_dir() {
                continue;
            }
            let Some(files) = read_cache_dir(&directory)? else {
                continue;
            };
            for file in files {
                let path = file?.path();
                if !path.extension().is_some_and(|extension| {
                    extension.eq_ignore_ascii_case("erofs")
                        || extension.eq_ignore_ascii_case("ext4")
                }) {
                    continue;
                }
                let metadata = match path.metadata() {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(error).with_context(|| format!("stat {}", path.display()));
                    }
                };
                if metadata.is_file() {
                    images.push(CachedDistroImage {
                        release: release.to_owned(),
                        path,
                        size_bytes: metadata.len(),
                    });
                }
            }
        }
    }
    images.sort_by(|a, b| a.release.cmp(&b.release).then_with(|| a.path.cmp(&b.path)));
    Ok(images)
}

fn read_cache_dir(directory: &Path) -> Result<Option<fs::ReadDir>> {
    match fs::read_dir(directory) {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("read cache directory {}", directory.display()))
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn download_to_file(
    urls: &[String],
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    let mut last_err = None;

    let agent = http_agent();
    for url in urls {
        match agent.get(url).call() {
            Ok(resp) => {
                let mut reader = resp.into_reader();
                let mut out = tempfile::NamedTempFile::new_in(parent)?;
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut size = 0u64;
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    size += n as u64;
                    if size > expected_size.unwrap_or(MAX_BUNDLE_BYTES) {
                        bail!("{url}: download exceeds its size limit");
                    }
                    out.write_all(&buf[..n])?;
                    hasher.update(&buf[..n]);
                }
                if let Some(expected) = expected_size
                    && size != expected
                {
                    bail!("{url}: downloaded {size} bytes, expected {expected}");
                }
                out.flush()?;

                let got: String = hasher
                    .finalize()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                if got != expected_sha256 {
                    last_err = Some(format!(
                        "{url}: SHA-256 mismatch (got {got}, expected {expected_sha256})"
                    ));
                    continue;
                }
                out.persist(dest)
                    .with_context(|| format!("persist download to {}", dest.display()))?;
                return Ok(());
            }
            Err(e) => {
                last_err = Some(format!("{url}: {e}"));
            }
        }
    }

    bail!(
        "failed to download {}: {}",
        dest.display(),
        last_err.unwrap_or_else(|| "no URLs".into())
    )
}

/// Ensure `unkernel.wasm` is present locally (reusing explicit path, env override, or cache,
/// or downloading pinned version over HTTPS if `offline == false`).
pub fn resolve_bundle_path(
    explicit: Option<&Path>,
    cache_root: &Path,
    version: &str,
    offline: bool,
) -> Result<PathBuf> {
    Ok(resolve_bundle(explicit, cache_root, version, offline)?.0)
}

fn resolve_bundle(
    explicit: Option<&Path>,
    cache_root: &Path,
    version: &str,
    offline: bool,
) -> Result<(PathBuf, Option<String>)> {
    validate_version(version)?;
    if let Some(p) = explicit {
        if !p.exists() {
            bail!("bundle file not found: {}", p.display());
        }
        return Ok((p.to_path_buf(), None));
    }
    if let Ok(env_path) = std::env::var("UNKERNEL_BUNDLE_PATH")
        && !env_path.is_empty()
    {
        let p = PathBuf::from(env_path);
        if p.exists() {
            return Ok((p, None));
        }
    }

    let ver_dir = cache_root.join(format!("v{version}"));
    let cached = ver_dir.join("unkernel.wasm");
    let expected_sha = bundle_pin(version)?;
    if fs::metadata(&cached).is_ok_and(|m| m.is_file() && m.len() <= MAX_BUNDLE_BYTES)
        && sha256_file(&cached).is_ok_and(|sha| sha == expected_sha)
    {
        return Ok((cached, Some(expected_sha)));
    }

    if offline {
        bail!(
            "unkernel.wasm not cached at {} and --offline is set (pass --bundle PATH or run `unkernel-rs fetch`)",
            cached.display()
        );
    }

    let base_override = artifact_base_url()?;
    let urls = bundle_urls(version, base_override.as_deref());
    download_to_file(&urls, &cached, &expected_sha, None)?;
    Ok((cached, Some(expected_sha)))
}

fn distro_pin(version: &str, name: &str) -> Result<String> {
    match (version, name) {
        (DEFAULT_UNKERNEL_VERSION, "alpine") => Ok(DEFAULT_ALPINE_SHA256.into()),
        (DEFAULT_UNKERNEL_VERSION, "debian") => Ok(DEFAULT_DEBIAN_SHA256.into()),
        _ => {
            let pin = std::env::var("UNKERNEL_RS_DISTRO_SHA256").unwrap_or_default();
            if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!(
                    "set UNKERNEL_RS_DISTRO_SHA256 to an independently trusted digest for {name} {version}, or supply --distro-file"
                );
            }
            Ok(pin.to_ascii_lowercase())
        }
    }
}

/// Copy and hash the same stream into a private file retained for all VM reads.
fn open_distro_disk(path: &Path, pin: Option<&str>) -> Result<std::sync::Arc<File>> {
    let source = File::open(path)?;
    let Some(pin) = pin else {
        return Ok(std::sync::Arc::new(source));
    };
    let mut source = source.take(MAX_DISTRO_BYTES + 1);
    let mut private = tempfile::tempfile()?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    let mut total = 0u64;
    loop {
        let n = source.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_DISTRO_BYTES {
            bail!("distro size exceeds limit");
        }
        digest.update(&buffer[..n]);
        private.write_all(&buffer[..n])?;
    }
    if format!("{:x}", digest.finalize()) != pin {
        bail!("distro image checksum mismatch");
    }
    Ok(std::sync::Arc::new(private))
}

/// Ensure the named distro image (`alpine`, `debian`, etc.) is available locally.
pub fn resolve_distro_path(
    distro_name: Option<&str>,
    explicit_file: Option<&Path>,
    cache_root: &Path,
    version: &str,
    offline: bool,
) -> Result<Option<PathBuf>> {
    validate_version(version)?;
    if let Some(p) = explicit_file {
        if !p.exists() {
            bail!("distro image not found: {}", p.display());
        }
        return Ok(Some(p.to_path_buf()));
    }
    let Some(name) = distro_name else {
        return Ok(None);
    };
    if name.is_empty() || name == "none" {
        return Ok(None);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        bail!("invalid distro name {name:?} (expected [a-z0-9]+)");
    }

    let base_override = artifact_base_url()?;
    let base = distro_base_url(version, base_override.as_deref());
    let pin = distro_pin(version, name)?;
    let entry = match (version, name) {
        (DEFAULT_UNKERNEL_VERSION, "alpine") => DistroEntry {
            name: name.into(),
            file: "alpine.erofs".into(),
            size: 4_046_848,
            sha256: DEFAULT_ALPINE_SHA256.into(),
        },
        (DEFAULT_UNKERNEL_VERSION, "debian") => DistroEntry {
            name: name.into(),
            file: "debian.erofs".into(),
            size: 77_791_232,
            sha256: DEFAULT_DEBIAN_SHA256.into(),
        },
        _ if offline => {
            let release = format!("v{version}");
            for root in
                std::iter::once(cache_root.to_path_buf()).chain(upstream_unkernel_cache_root())
            {
                let path = root.join(&release).join(format!("{name}.erofs"));
                if fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= MAX_DISTRO_BYTES)
                    && sha256_file(&path).is_ok_and(|sha| sha == pin)
                {
                    return Ok(Some(path));
                }
            }
            bail!("no cached {name} image matching the trusted pin");
        }
        _ => fetch_distro_entry(&base, name)?,
    };
    if !entry.sha256.eq_ignore_ascii_case(&pin) {
        bail!("distro release metadata does not match the independently trusted SHA-256");
    }
    let release = format!("v{version}");
    let ver_dir = cache_root.join(&release);
    let upstream_dir = upstream_unkernel_cache_root().map(|root| root.join(&release));
    let local_filename = format!("{name}.erofs");
    for dir in std::iter::once(ver_dir.clone()).chain(upstream_dir) {
        let path = dir.join(&local_filename);
        if cached_distro_matches(&path, &entry) {
            return Ok(Some(path));
        }
    }

    if offline {
        bail!(
            "no verified cached image for {name:?} in {} (run `unkernel-rs fetch` or pass --distro-file PATH)",
            ver_dir.display()
        );
    }
    let dest = ver_dir.join(local_filename);
    let img_url = format!("{base}{}", entry.file);
    download_to_file(&[img_url], &dest, &pin, Some(entry.size))?;
    Ok(Some(dest))
}

fn cached_distro_matches(path: &Path, entry: &DistroEntry) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == entry.size)
        && sha256_file(path).is_ok_and(|sha256| sha256.eq_ignore_ascii_case(&entry.sha256))
}

fn fetch_distro_entry(base: &str, name: &str) -> Result<DistroEntry> {
    let index_url = format!("{base}distros.json");
    let index_text = http_agent()
        .get(&index_url)
        .call()
        .with_context(|| format!("GET {index_url}"))?
        .into_string()
        .with_context(|| format!("read {index_url}"))?;
    let index: DistroIndex =
        serde_json::from_str(&index_text).with_context(|| format!("parse {index_url}"))?;
    let entry = index
        .distros
        .into_iter()
        .find(|d| d.name == name)
        .ok_or_else(|| format_err!("distro {name:?} not found in {index_url}"))?;
    if entry.size > MAX_DISTRO_BYTES
        || entry.sha256.len() != 64
        || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("invalid distro size or SHA-256 in release index");
    }
    if !entry
        .file
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !entry
            .file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || entry.file.contains("..")
        || entry.file.ends_with('.')
    {
        bail!("unsafe distro filename in index: {:?}", entry.file);
    }
    Ok(entry)
}

fn prepare_freebsd_artifacts(
    engine: &Engine,
    cache_root: &Path,
    offline: bool,
    epoch_enabled: bool,
    cache_mode: KernelCacheMode,
) -> Result<ResolvedArtifacts> {
    let base_override = artifact_base_url()?;
    let freebsd_base = freebsd_base_url(base_override.as_deref());
    let fb_dir = cache_root.join("freebsd");
    fs::create_dir_all(&fb_dir).with_context(|| format!("mkdir {}", fb_dir.display()))?;
    let kernel_path = fb_dir.join("freebsd.wasm");
    let root_path = fb_dir.join("freebsd-minimal.uzip");

    // FreeBSD build published 2026-12-04, stass/freebsd-src-wasm@6fb6d500.
    const KERNEL_SHA: &str = "47269b8784341b764df49efb7e4571ecfd7abcd63d2b7f7afd45688e90ae32d7";
    const ROOT_SHA: &str = "a1934b33d607369e7aa240028a41a47f91f6b5c8dff23772d4c31a2c17c07334";
    const KERNEL_SIZE: u64 = 5_067_664;
    for (path, filename, sha, size) in [
        (
            &kernel_path,
            "kernel-47269b8784341b76.wasm",
            KERNEL_SHA,
            KERNEL_SIZE,
        ),
        (
            &root_path,
            "minimal-a1934b33d607369e.uzip",
            ROOT_SHA,
            52_621_312,
        ),
    ] {
        if fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == size)
            && sha256_file(path).is_ok_and(|digest| digest == sha)
        {
            continue;
        }
        if offline {
            bail!(
                "verified FreeBSD artifact missing at {} in offline mode",
                path.display()
            );
        }
        download_to_file(
            &[format!("{freebsd_base}{filename}")],
            path,
            sha,
            Some(size),
        )?;
    }

    let t0 = Instant::now();
    let cwasm_name = format!(
        "freebsd-{KERNEL_SHA}-wt48-mg1-{}-ep{}.cwasm",
        std::env::consts::ARCH,
        if epoch_enabled { 1 } else { 0 }
    );
    let cwasm_path = fb_dir.join(cwasm_name);
    let (module, from_cwasm_cache) = load_or_compile(engine, &cwasm_path, cache_mode, || {
        let mut raw = Vec::new();
        File::open(&kernel_path)?
            .take(KERNEL_SIZE + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 != KERNEL_SIZE || sha256_hex(&raw) != KERNEL_SHA {
            bail!("FreeBSD kernel checksum mismatch");
        }
        let patched = crate::kwpatch::ensure_mutable_globals_exported(&raw)?;
        Module::new(engine, patched)
    })?;

    Ok(ResolvedArtifacts {
        module,
        from_cwasm_cache,
        load_ms: t0.elapsed().as_millis() as u64,
        initrd: Vec::new(),
        datadisk_template: Vec::new(),
        cmdline: "vfs.root.mountfrom=ufs:/dev/kwblk0.uzip".to_string(),
        distro_disk: Some(open_distro_disk(&root_path, Some(ROOT_SHA))?),
        distro_path: Some(root_path),
        cache_dir: fb_dir,
        cwasm_path,
    })
}

/// Load (or unpack + Cranelift-compile + cache) the SMP Wasm module, initrd, cmdline, and distro.
#[allow(clippy::too_many_arguments)]
pub fn prepare_artifacts(
    engine: &Engine,
    bundle_override: Option<&Path>,
    distro_name: Option<&str>,
    distro_file_override: Option<&Path>,
    cache_root: &Path,
    version: &str,
    offline: bool,
    epoch_enabled: bool,
    rebuild_cache: bool,
) -> Result<ResolvedArtifacts> {
    prepare_artifacts_for_cpus(
        engine,
        bundle_override,
        distro_name,
        distro_file_override,
        cache_root,
        version,
        offline,
        epoch_enabled,
        KernelCacheMode::from_options(rebuild_cache, false),
        1,
    )
}

/// Prepare the kernel for the requested CPU count. Multi-vCPU kernels expose
/// their blocking waits to the host so all workers can be interrupted at exit.
#[allow(clippy::too_many_arguments)]
pub fn prepare_artifacts_for_cpus(
    engine: &Engine,
    bundle_override: Option<&Path>,
    distro_name: Option<&str>,
    distro_file_override: Option<&Path>,
    cache_root: &Path,
    version: &str,
    offline: bool,
    epoch_enabled: bool,
    cache_mode: KernelCacheMode,
    cpus: u32,
) -> Result<ResolvedArtifacts> {
    validate_version(version)?;
    if !(1..=crate::host::MAX_VCPUS).contains(&cpus) {
        bail!("unsupported vCPU count {cpus}");
    }
    if cpus > 1 && distro_name == Some("freebsd") {
        bail!("multiple vCPUs require the Linux SMP kernel");
    }
    if bundle_override.is_none() && distro_file_override.is_none() && distro_name == Some("freebsd")
    {
        return prepare_freebsd_artifacts(engine, cache_root, offline, epoch_enabled, cache_mode);
    }
    let ver_dir = cache_root.join(format!("v{version}"));
    fs::create_dir_all(&ver_dir).with_context(|| format!("mkdir {}", ver_dir.display()))?;

    let (bundle_path, expected_sha) =
        resolve_bundle(bundle_override, cache_root, version, offline)?;
    let distro_path = resolve_distro_path(
        distro_name,
        distro_file_override,
        cache_root,
        version,
        offline,
    )?;

    let t0 = Instant::now();
    let mut bundle_bytes = Vec::new();
    File::open(&bundle_path)?
        .take(MAX_BUNDLE_BYTES + 1)
        .read_to_end(&mut bundle_bytes)?;
    if bundle_bytes.len() as u64 > MAX_BUNDLE_BYTES {
        bail!("kernel bundle exceeds size limit");
    }
    let bundle_sha = sha256_hex(&bundle_bytes);
    if expected_sha.as_ref().is_some_and(|pin| pin != &bundle_sha) {
        bail!("kernel bundle checksum mismatch");
    }
    // Keep the existing single-CPU filename for the pinned upstream kernel.
    let cache_id = if bundle_sha == DEFAULT_BUNDLE_SHA256 {
        &DEFAULT_SMP_SHA256[..12]
    } else {
        &bundle_sha
    };
    let smp = cpus > 1;
    let cwasm_path = ver_dir.join(format!(
        "unkernel-smp-{cache_id}-wt48-mg1-wait2-{}-ep{}.cwasm",
        std::env::consts::ARCH,
        u8::from(epoch_enabled),
    ));
    let parts = BundleParts::parse(&bundle_bytes)?;
    let (module, from_cwasm_cache) = load_or_compile(engine, &cwasm_path, cache_mode, || {
        let wasm = crate::kwpatch::ensure_mutable_globals_exported(&parts.smp_kernel()?)?;
        let wasm = crate::kernel_wait::interruptible_kernel(&wasm)?;
        Module::new(engine, wasm)
    })?;
    if smp && module.get_export("kw_secondary_entry").is_none() {
        bail!("multiple vCPUs require an SMP kernel exporting kw_secondary_entry");
    }

    let load_ms = t0.elapsed().as_millis() as u64;
    Ok(ResolvedArtifacts {
        module,
        from_cwasm_cache,
        load_ms,
        initrd: parts.initrd.to_vec(),
        datadisk_template: parts.datadisk.to_vec(),
        cmdline: parts.cmdline.to_owned(),
        distro_disk: distro_path
            .as_deref()
            .map(|path| {
                let pin = if distro_file_override.is_none() {
                    distro_name
                        .map(|name| distro_pin(version, name))
                        .transpose()?
                } else {
                    None
                };
                open_distro_disk(path, pin.as_deref())
            })
            .transpose()?,
        distro_path,
        cache_dir: ver_dir,
        cwasm_path,
    })
}

fn load_or_compile(
    engine: &Engine,
    cache_path: &Path,
    mode: KernelCacheMode,
    compile: impl FnOnce() -> Result<Module>,
) -> Result<(Module, bool)> {
    if mode == KernelCacheMode::MemoryOnly {
        return Ok((compile()?, false));
    }
    let Some(key) = native::key_for(cache_path) else {
        return Ok((compile()?, false));
    };
    if mode == KernelCacheMode::Reuse
        && let Some(module) = native::load(engine, cache_path, &key)
    {
        return Ok((module, true));
    }
    let module = compile()?;
    if let Ok(serialized) = module.serialize() {
        let _ = native::store(cache_path, &key, &serialized);
    }
    Ok((module, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_disk_reads_the_exact_verified_copy() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("image");
        fs::write(&path, b"original")?;
        let digest = sha256_hex(b"original");
        let image = open_distro_disk(&path, Some(&digest))?;
        fs::write(&path, b"modified")?;
        let mut data = [0; 8];
        crate::disk::file_read_exact_at(&image, &mut data, 0)?;
        assert_eq!(&data, b"original");
        assert!(open_distro_disk(&path, Some(&digest)).is_err());
        Ok(())
    }

    #[test]
    fn cached_distro_requires_the_expected_digest() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("debian.erofs");
        let image = b"expected bytes";
        let entry = DistroEntry {
            name: "debian".into(),
            file: "debian.erofs".into(),
            size: image.len() as u64,
            sha256: sha256_hex(image),
        };
        fs::write(&path, image)?;
        assert!(cached_distro_matches(&path, &entry));
        fs::write(&path, b"modified bytes")?;
        assert!(!cached_distro_matches(&path, &entry));
        Ok(())
    }

    #[test]
    fn disk_cache_can_be_reused_rebuilt_or_bypassed() -> Result<()> {
        use KernelCacheMode::{MemoryOnly, Rebuild, Reuse};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kernel.cwasm");
        let engine = Engine::default();
        let compile = || Module::new(&engine, b"\0asm\x01\0\0\0");
        assert!(!load_or_compile(&engine, &path, MemoryOnly, compile)?.1);
        assert!(!path.exists());
        assert!(!load_or_compile(&engine, &path, Reuse, compile)?.1);
        if native::key_for(&path).is_none() {
            // On hosts without a private key store every request compiles from Wasm.
            assert!(!path.exists());
            assert!(!load_or_compile(&engine, &path, Reuse, compile)?.1);
            return Ok(());
        }
        let (_, hit) = load_or_compile(&Engine::default(), &path, Reuse, || {
            bail!("unexpected miss")
        })?;
        assert!(hit);
        let copied = dir.path().join("another-kernel.cwasm");
        fs::copy(&path, &copied)?;
        assert!(!load_or_compile(&engine, &copied, Reuse, compile)?.1);
        let mut altered = fs::read(&path)?;
        *altered.last_mut().unwrap() ^= 1;
        fs::write(&path, altered)?;
        assert!(!load_or_compile(&engine, &path, Reuse, compile)?.1);
        assert!(!load_or_compile(&engine, &path, MemoryOnly, compile)?.1);
        assert!(!load_or_compile(&engine, &path, Rebuild, compile)?.1);
        Ok(())
    }

    #[test]
    fn release_versions_are_single_cache_components() {
        assert!(validate_version(DEFAULT_UNKERNEL_VERSION).is_ok());
        for version in ["", "../local", "1/test", "1\\test", "1?x", "1."] {
            assert!(validate_version(version).is_err());
        }
    }

    #[test]
    fn artifact_base_url_override_validates_and_rewrites_urls() -> Result<()> {
        assert_eq!(parse_artifact_base_url("")?, None);
        assert_eq!(parse_artifact_base_url("   ")?, None);
        assert_eq!(
            parse_artifact_base_url("https://mirror.internal/unkernel/")?,
            Some("https://mirror.internal/unkernel".to_string())
        );
        assert_eq!(
            parse_artifact_base_url("http://127.0.0.1:8080/mirror")?,
            Some("http://127.0.0.1:8080/mirror".to_string())
        );
        assert!(parse_artifact_base_url("file:///etc/passwd").is_err());
        assert!(parse_artifact_base_url("not-a-url").is_err());

        let base = Some("https://mirror.internal/unkernel");
        assert_eq!(
            bundle_urls("1.2.3", base),
            vec!["https://mirror.internal/unkernel/v1.2.3/unkernel.wasm"]
        );
        assert_eq!(
            distro_base_url("1.2.3", base),
            "https://mirror.internal/unkernel/v1.2.3/"
        );
        assert_eq!(
            freebsd_base_url(base),
            "https://mirror.internal/unkernel/freebsd/"
        );
        assert_eq!(bundle_urls("1.2.3", None).len(), 2);
        Ok(())
    }

    #[test]
    fn mirror_download_still_enforces_pinned_sha256() -> Result<()> {
        use std::io::Write;
        use std::net::TcpListener;

        let payload = b"verified-mirror-artifact";
        let good_sha = sha256_hex(payload);
        let bad_sha = sha256_hex(b"different-artifact");

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req = [0u8; 1024];
                    let _ = stream.read(&mut req);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(payload);
                }
            }
        });

        let dir = tempfile::tempdir()?;
        let url = format!("http://{addr}/v1.0/unkernel.wasm");
        let ok_dest = dir.path().join("ok.wasm");
        download_to_file(std::slice::from_ref(&url), &ok_dest, &good_sha, None)?;
        assert_eq!(fs::read(&ok_dest)?, payload);

        let bad_dest = dir.path().join("bad.wasm");
        assert!(download_to_file(std::slice::from_ref(&url), &bad_dest, &bad_sha, None).is_err());
        assert!(!bad_dest.exists());
        let _ = server.join();
        Ok(())
    }

    #[test]
    fn legacy_cwasm_magic_is_rejected_and_recompiled() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("legacy-kernel.cwasm");
        let engine = Engine::default();
        let compile = || Module::new(&engine, b"\0asm\x01\0\0\0");
        // Seed a fake v1 ("UKCW1") cache file and confirm load_or_compile treats it as a miss.
        fs::write(&path, b"UKCW1legacy-payload")?;
        let (_, hit) = load_or_compile(&engine, &path, KernelCacheMode::Reuse, compile)?;
        assert!(!hit);
        if native::key_for(&path).is_some() {
            let bytes = fs::read(&path)?;
            assert!(bytes.starts_with(b"UKCW2"));
        }
        Ok(())
    }
}

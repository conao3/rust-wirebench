//! Zero-daemon OCI / Docker Registry v2 image puller & layer unpacker.
//!
//! Pulls public OCI/Docker images (Docker Hub, GHCR, Quay, Harbor) over HTTPS in pure Rust,
//! selects the `linux/arm64` (or requested architecture) manifest from multi-arch indexes,
//! unpacks gzip/plain tar layers with OCI whiteout handling into a local cache directory, and
//! returns the cached rootfs path ready to be mounted `:cow` at `/mnt/oci`.

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_tempfile::cap_std::fs::{Dir, OpenOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use wasmtime::error::Context;
use wasmtime::{Result, bail, format_err};

pub(crate) mod metadata;
mod registry;
use metadata::{ImageMetadata, LINK_MODE};
use registry::{MAX_JSON, Registry, copy_verified, descriptor, descriptor_json, read_json};

const ACCEPT_MANIFEST: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OciImageConfig {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OciRootfs {
    pub(crate) staging: Arc<tempfile::TempDir>,
    pub rootfs_dir: PathBuf,
    pub config: OciImageConfig,
    pub from_cache: bool,
}

impl OciRootfs {
    pub(crate) fn metadata(&self) -> Option<ImageMetadata> {
        cfg!(windows).then(|| ImageMetadata::new(self.rootfs_dir.with_file_name("metadata")))
    }
}

/// Parse a Docker/OCI image reference (e.g. `alpine:3.21`, `python:3.13-alpine`, `ghcr.io/org/app:v1`).
pub fn parse_image_ref(raw: &str) -> Result<ImageRef> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("empty OCI image reference");
    }

    // Split digest or tag
    let (name_part, reference) = if let Some((n, d)) = raw.split_once('@') {
        (n, d.to_string())
    } else if let Some(colon) = raw.rfind(':') {
        let after = &raw[colon + 1..];
        if !after.contains('/') {
            (&raw[..colon], after.to_string())
        } else {
            (raw, "latest".to_string())
        }
    } else {
        (raw, "latest".to_string())
    };

    let (registry, repository) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            let reg = if first == "docker.io" || first == "index.docker.io" {
                "registry-1.docker.io".to_string()
            } else {
                first.to_string()
            };
            let repo = if reg == "registry-1.docker.io" && !rest.contains('/') {
                format!("library/{rest}")
            } else {
                rest.to_string()
            };
            (reg, repo)
        }
        Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
        None => (
            "registry-1.docker.io".to_string(),
            format!("library/{name_part}"),
        ),
    };

    if repository.len() > 255
        || repository.split('/').any(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
                || !s.as_bytes()[0].is_ascii_alphanumeric()
                || !s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
        })
    {
        bail!("invalid OCI repository");
    }
    if raw.contains('@') {
        registry::sha256(&reference)?;
    } else if reference.is_empty()
        || reference.len() > 128
        || reference.starts_with(['-', '.'])
        || !reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        bail!("invalid OCI image tag");
    }

    Ok(ImageRef {
        registry,
        repository,
        reference,
    })
}

fn is_windows_reserved_stem(bytes: &[u8]) -> bool {
    let stem = bytes.split(|&b| b == b'.').next().unwrap_or(bytes);
    let trimmed = stem
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(&[][..], |end| &stem[..=end]);
    if trimmed.eq_ignore_ascii_case(b"CON")
        || trimmed.eq_ignore_ascii_case(b"PRN")
        || trimmed.eq_ignore_ascii_case(b"AUX")
        || trimmed.eq_ignore_ascii_case(b"NUL")
    {
        return true;
    }
    trimmed.len() == 4
        && trimmed[3].is_ascii_digit()
        && trimmed[3] != b'0'
        && (trimmed[..3].eq_ignore_ascii_case(b"COM") || trimmed[..3].eq_ignore_ascii_case(b"LPT"))
}

/// Resolve directory links in the image's namespace, including absolute Linux
/// targets. No host filesystem operation is given an unresolved parent link.
fn layer_path(
    root: &Path,
    path: &Path,
    metadata: Option<&ImageMetadata>,
    follow_leaf: bool,
) -> Result<PathBuf> {
    let mut rel = PathBuf::new();
    let mut pending = path.to_owned();
    for _ in 0..=40 {
        if pending.as_os_str().len() > 4096 || pending.components().count() > 128 {
            bail!("OCI entry path exceeds length or depth limit");
        }
        let mut parts = pending.components();
        let mut redirect = None;
        while let Some(part) = parts.next() {
            match part {
                Component::RootDir => rel.clear(),
                Component::CurDir => {}
                Component::ParentDir => {
                    rel.pop();
                }
                Component::Prefix(_) => bail!("invalid Linux image path {}", path.display()),
                Component::Normal(name) => {
                    let bytes = name.as_encoded_bytes();
                    if cfg!(windows)
                        && (bytes.contains(&b':')
                            || bytes.ends_with(b".")
                            || bytes.ends_with(b" ")
                            || is_windows_reserved_stem(bytes))
                    {
                        bail!("invalid Windows backing filename {:?}", name);
                    }
                    rel.push(name);
                    if rel.as_os_str().len() > 4096 || rel.components().count() > 128 {
                        bail!("resolved OCI entry path exceeds length or depth limit");
                    }
                    if !follow_leaf && parts.as_path().as_os_str().is_empty() {
                        return Ok(rel);
                    }
                    let physical = root.join(&rel);
                    let target = if let Some(image) = metadata
                        && image.mode(&rel)? == Some(LINK_MODE)
                    {
                        Some(PathBuf::from(fs::read_to_string(&physical)?))
                    } else {
                        match fs::symlink_metadata(&physical) {
                            Ok(meta) if meta.is_symlink() => Some(fs::read_link(&physical)?),
                            Ok(_) => None,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                            Err(e) => return Err(e.into()),
                        }
                    };
                    if let Some(target) = target {
                        rel.pop();
                        redirect = Some(target.join(parts.as_path()));
                        break;
                    }
                }
            }
        }
        let Some(next) = redirect else { return Ok(rel) };
        pending = next;
    }
    bail!(
        "too many directory links in OCI image path {}",
        path.display()
    )
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

// Whiteouts remove only lower layers, even when the tar puts the marker
// after new entries in the same directory.
fn remove_lower(
    root: &Path,
    rel: &Path,
    added: &HashSet<PathBuf>,
    metadata: Option<&ImageMetadata>,
) -> Result<()> {
    let path = root.join(rel);
    if added.contains(rel) {
        if fs::symlink_metadata(&path)?.is_dir() {
            for entry in fs::read_dir(path)? {
                remove_lower(root, &rel.join(entry?.file_name()), added, metadata)?;
            }
        }
    } else {
        remove_if_present(&path)?;
        if let Some(image) = metadata {
            remove_if_present(&image.record_path(rel)?)?;
            remove_if_present(&image.children_path(rel)?)?;
        }
    }
    Ok(())
}

struct ExtractBudget {
    decoded: u64,
    file_bytes: u64,
    entries: usize,
    path_bytes: usize,
}

impl Default for ExtractBudget {
    fn default() -> Self {
        Self {
            decoded: 4 << 30,
            file_bytes: 4 << 30,
            entries: 100_000,
            path_bytes: 32 << 20,
        }
    }
}

// tar reads GNU and PAX extensions internally before yielding the next entry.
// Give the header parser its own small window, independent of the file budget.
struct TarWindow<'a, R> {
    inner: R,
    left: &'a Cell<u64>,
}

impl<R: Read> Read for TarWindow<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.left.get().min(buf.len() as u64) as usize;
        if n == 0 && !buf.is_empty() {
            return Err(io::Error::other("OCI tar record exceeds limit"));
        }
        let read = self.inner.read(&mut buf[..n])?;
        self.left.set(self.left.get() - read as u64);
        Ok(read)
    }
}

fn unpack_layer_tar<R: Read>(
    reader: R,
    rootfs: &Path,
    metadata: Option<&ImageMetadata>,
    budget: &mut ExtractBudget,
) -> Result<()> {
    const HEADER_BUDGET: u64 = 1 << 20;
    let remaining = Cell::new(HEADER_BUDGET);
    let mut stream = reader.take(budget.decoded + 1);
    let mut archive = tar::Archive::new(TarWindow {
        inner: &mut stream,
        left: &remaining,
    });
    let mut added = HashSet::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        budget.entries = budget
            .entries
            .checked_sub(1)
            .ok_or_else(|| format_err!("too many OCI entries"))?;
        let size = entry.size();
        if size > 1 << 30 {
            bail!("OCI entry exceeds size limit");
        }
        remaining.set(size);
        let raw_path = entry.path()?.into_owned();
        unpack_entry(&mut entry, &raw_path, rootfs, metadata, &mut added, budget)
            .with_context(|| format!("unpack OCI entry {}", raw_path.display()))?;
        io::copy(&mut entry, &mut io::sink())?;
        remaining.set(HEADER_BUDGET);
    }
    // Include padding and verify the gzip trailer, even if tar stopped early.
    io::copy(&mut stream, &mut io::sink())?;
    budget.decoded = stream
        .limit()
        .checked_sub(1)
        .ok_or_else(|| format_err!("OCI image exceeds decoded size limit"))?;
    Ok(())
}

fn unpack_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    raw_path: &Path,
    rootfs: &Path,
    metadata: Option<&ImageMetadata>,
    added: &mut HashSet<PathBuf>,
    budget: &mut ExtractBudget,
) -> Result<()> {
    let rel = layer_path(rootfs, raw_path, metadata, false)?;
    if rel.as_os_str().is_empty() {
        if entry.header().entry_type().is_dir()
            && let Some(image) = metadata
        {
            image.set_mode(&rel, entry.header().mode()? & 0o7777)?;
        }
        return Ok(());
    }

    // Handle OCI whiteouts (.wh.<name> and opaque dir .wh..wh..opq)
    if let Some(fname) = rel.file_name().and_then(|s| s.to_str()) {
        if fname == ".wh..wh..opq" {
            if let Some(parent) = rel.parent() {
                let dir = rootfs.join(parent);
                if dir.is_dir() {
                    for child in fs::read_dir(&dir)? {
                        remove_lower(rootfs, &parent.join(child?.file_name()), added, metadata)?;
                    }
                }
            }
            return Ok(());
        }
        if let Some(target_name) = fname.strip_prefix(".wh.") {
            if target_name.is_empty() || target_name == "." || target_name == ".." {
                bail!("invalid OCI whiteout {}", rel.display());
            }
            let target = rel.with_file_name(target_name);
            remove_lower(rootfs, &target, added, metadata)?;
            return Ok(());
        }
    }

    let dst = rootfs.join(&rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    let etype = entry.header().entry_type();
    let mut mode = entry.header().mode()? & 0o7777;
    if etype.is_file() || etype.is_symlink() || etype.is_hard_link() {
        remove_if_present(&dst)?;
        if let Some(metadata) = metadata {
            remove_if_present(&metadata.children_path(&rel)?)?;
        }
    }
    if etype.is_dir() {
        if dst.symlink_metadata().is_ok_and(|meta| !meta.is_dir()) {
            fs::remove_file(&dst)?;
        }
        fs::create_dir_all(&dst)?;
    } else if etype.is_file() {
        budget.file_bytes = budget
            .file_bytes
            .checked_sub(entry.size())
            .ok_or_else(|| format_err!("OCI image exceeds file byte limit"))?;
        let mut out = File::create_new(&dst)?;
        if std::io::copy(entry, &mut out)? != entry.size() {
            bail!("truncated OCI file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        }
    } else if etype.is_symlink() {
        if entry.link_name_bytes().is_none_or(|link| link.len() > 4096) {
            bail!("invalid or oversized OCI link target");
        }
        if metadata.is_some() {
            let target = entry
                .link_name_bytes()
                .ok_or_else(|| format_err!("missing OCI symlink target"))?;
            fs::write(&dst, &target)?;
            mode = LINK_MODE;
        } else {
            #[cfg(unix)]
            {
                let target = entry
                    .link_name()?
                    .ok_or_else(|| format_err!("missing OCI symlink target"))?;
                std::os::unix::fs::symlink(target, &dst)?;
            }
        }
    } else if etype.is_hard_link() {
        let link_target = entry
            .link_name()?
            .ok_or_else(|| format_err!("missing OCI hardlink target"))?;
        let rel_target = layer_path(rootfs, &link_target, metadata, false)?;
        let src = rootfs.join(&rel_target);
        if let Err(error) = fs::hard_link(&src, &dst) {
            let source = fs::symlink_metadata(&src)?;
            if !source.is_file() {
                return Err(error.into());
            }
            budget.file_bytes = budget
                .file_bytes
                .checked_sub(source.len())
                .ok_or_else(|| format_err!("OCI hardlink copy exceeds file byte limit"))?;
            fs::copy(&src, &dst)?;
        }
        if let Some(metadata) = metadata {
            mode = metadata
                .mode(&rel_target)?
                .ok_or_else(|| format_err!("missing OCI hardlink metadata"))?;
        }
    } else {
        return Ok(());
    }
    if let Some(metadata) = metadata {
        metadata.set_mode(&rel, mode)?;
    }
    for path in rel.ancestors() {
        if !added.insert(path.to_owned()) {
            break;
        }
        budget.path_bytes = budget
            .path_bytes
            .checked_sub(path.as_os_str().len() + 1)
            .ok_or_else(|| format_err!("OCI image exceeds path budget"))?;
    }
    Ok(())
}

/// Fetch (or load from cache) an OCI/Docker image rootfs for the given architecture (`"arm64"`).
#[derive(Serialize, Deserialize)]
struct ImageRecipe {
    config: OciImageConfig,
    layers: Vec<serde_json::Value>,
}

fn read_recipe(dir: &Dir, name: &str, key: &ring::hmac::Key) -> Option<ImageRecipe> {
    let mut file = cache_file(dir, name).ok()?;
    let mut tag = [0; 32];
    file.read_exact(&mut tag).ok()?;
    let mut bytes = Vec::new();
    file.take(3 * MAX_JSON + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > 3 * MAX_JSON {
        return None;
    }
    ring::hmac::verify(key, &bytes, &tag).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn cache_file(dir: &Dir, name: &str) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_tempfile::cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &opts)?.into_std();
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected regular OCI cache file"));
    }
    Ok(file)
}

fn fetch_recipe(
    registry: &mut Registry,
    base: &str,
    parsed: &ImageRef,
    arch: &str,
    image_ref: &str,
) -> Result<ImageRecipe> {
    // 1. Fetch manifest (or multi-arch manifest list / OCI index)
    let manifest_url = format!("{base}/manifests/{}", parsed.reference);
    let pinned = parsed
        .reference
        .starts_with("sha256:")
        .then_some(parsed.reference.as_str());
    let mut manifest = read_json(
        registry
            .get(&manifest_url, Some(ACCEPT_MANIFEST))?
            .into_reader(),
        MAX_JSON,
        pinned,
    )?;

    if let Some(manifests) = manifest.get("manifests").and_then(|v| v.as_array()) {
        let chosen = manifests
            .iter()
            .find(|m| {
                let plat = m.get("platform");
                plat.and_then(|p| p.get("os")).and_then(|v| v.as_str()) == Some("linux")
                    && plat
                        .and_then(|p| p.get("architecture"))
                        .and_then(|v| v.as_str())
                        == Some(arch)
            })
            .ok_or_else(|| format_err!("OCI index for {image_ref} has no manifests"))?;
        manifest = descriptor_json(
            registry,
            &format!("{base}/manifests"),
            chosen,
            Some(ACCEPT_MANIFEST),
        )?;
    }

    // 2. Fetch optional image config blob (env, workdir)
    let mut img_cfg = OciImageConfig::default();
    if let Some(config) = manifest.get("config") {
        let val = descriptor_json(registry, &format!("{base}/blobs"), config, None)?;
        if let Some(c) = val.get("config") {
            if let Some(envs) = c.get("Env").and_then(|v| v.as_array()) {
                for e in envs.iter().filter_map(|v| v.as_str()) {
                    if let Some((k, v)) = e.split_once('=') {
                        img_cfg.env.insert(k.to_string(), v.to_string());
                    }
                }
            }
            if let Some(wd) = c.get("WorkingDir").and_then(|v| v.as_str())
                && !wd.is_empty()
            {
                img_cfg.working_dir = Some(wd.to_string());
            }
        }
    }

    let layers = manifest
        .get_mut("layers")
        .and_then(|v| v.as_array_mut())
        .ok_or_else(|| format_err!("OCI manifest missing layers"))?;
    Ok(ImageRecipe {
        config: img_cfg,
        layers: std::mem::take(layers),
    })
}

/// Each mount owns a fresh private extraction of verified blobs.
pub fn fetch_oci_rootfs(
    image_ref: &str,
    arch: &str,
    cache_dir: &Path,
    offline: bool,
) -> Result<OciRootfs> {
    let parsed = parse_image_ref(image_ref)?;
    let mut hasher = Sha256::new();
    hasher.update(
        format!(
            "{}/{}:{}@{}",
            parsed.registry, parsed.repository, parsed.reference, arch
        )
        .as_bytes(),
    );
    let key = format!("{:x}", hasher.finalize());
    fs::create_dir_all(cache_dir)?;
    let parent = Dir::open_ambient_dir(cache_dir, cap_tempfile::ambient_authority())?;
    if let Err(e) = parent.create_dir("oci-v2")
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e.into());
    }
    let dir = parent.open_dir_nofollow("oci-v2")?;
    let recipe_name = format!("{key}.recipe");
    let signing_key = crate::cache::oci_recipe_key(&key);
    let mut registry = None;
    let base = format!("https://{}/v2/{}", parsed.registry, parsed.repository);
    let cached = signing_key
        .as_ref()
        .and_then(|key| read_recipe(&dir, &recipe_name, key));
    let mut from_cache = cached.is_some();
    let recipe = match cached {
        Some(recipe) => recipe,
        None if offline => bail!(
            "no authenticated OCI manifest for {image_ref}. Fetch it once without offline mode"
        ),
        None => {
            let client = registry.insert(Registry::new(&parsed.registry)?);
            fetch_recipe(client, &base, &parsed, arch, image_ref)?
        }
    };
    let layers = &recipe.layers;
    if layers.len() > 128 {
        bail!("OCI image exceeds layer count limit");
    }
    let mut compressed_left: u64 = 2 << 30;
    let mut budget = ExtractBudget::default();
    let mut builder = tempfile::Builder::new();
    builder.prefix("unkernel-oci-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let staging = Arc::new(builder.tempdir()?);
    let tmp_rootfs = staging.path().join("rootfs");
    fs::create_dir(&tmp_rootfs)?;
    let metadata_dir = staging.path().join("metadata");
    let metadata = cfg!(windows).then(|| ImageMetadata::new(metadata_dir.clone()));
    if metadata.is_some() {
        fs::create_dir(&metadata_dir)?;
    }

    for layer in layers {
        let (digest, size) = descriptor(layer, compressed_left.min(512 << 20))?;
        compressed_left -= size;
        let media_type = layer
            .get("mediaType")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let blob_name = format!("{}.blob", registry::sha256(digest)?);
        let mut blob = tempfile::tempfile_in(staging.path())?;
        let verified = cache_file(&dir, &blob_name)
            .ok()
            .is_some_and(|file| copy_verified(file, &mut blob, digest, size).is_ok());
        if !verified {
            if offline {
                bail!("verified OCI layer {digest} unavailable offline");
            }
            from_cache = false;
            blob.set_len(0)?;
            blob.rewind()?;
            if registry.is_none() {
                registry = Some(Registry::new(&parsed.registry)?);
            }
            let url = format!("{base}/blobs/{digest}");
            copy_verified(
                registry.as_mut().unwrap().get(&url, None)?.into_reader(),
                &mut blob,
                digest,
                size,
            )?;
            if signing_key.is_some() {
                blob.rewind()?;
                let mut tmp = cap_tempfile::TempFile::new(&dir)?;
                io::copy(&mut blob, &mut tmp)?;
                tmp.replace(&blob_name)?;
            }
        }
        blob.rewind()?;
        if media_type.contains("gzip") || media_type.ends_with("+gzip") || media_type.is_empty() {
            unpack_layer_tar(
                flate2::read::MultiGzDecoder::new(blob),
                &tmp_rootfs,
                metadata.as_ref(),
                &mut budget,
            )
        } else {
            unpack_layer_tar(blob, &tmp_rootfs, metadata.as_ref(), &mut budget)
        }
        .with_context(|| format!("unpack OCI layer {digest}"))?;
    }

    // Ensure standard mount points exist for chroot bind mounts
    for d in ["proc", "dev", "sys", "tmp", "etc/ssl/certs"] {
        let rel = layer_path(&tmp_rootfs, Path::new(d), metadata.as_ref(), true)?;
        fs::create_dir_all(tmp_rootfs.join(rel))?;
    }

    if !from_cache && let Some(key) = &signing_key {
        let bytes = serde_json::to_vec(&recipe)?;
        if bytes.len() as u64 > 3 * MAX_JSON {
            bail!("OCI manifest exceeds cache limit");
        }
        let mut tmp = cap_tempfile::TempFile::new(&dir)?;
        tmp.write_all(ring::hmac::sign(key, &bytes).as_ref())?;
        tmp.write_all(&bytes)?;
        tmp.replace(&recipe_name)?;
    }

    Ok(OciRootfs {
        staging,
        rootfs_dir: tmp_rootfs,
        config: recipe.config,
        from_cache,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_recipe_is_bound_to_its_identity_and_exact_contents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = Dir::open_ambient_dir(temp.path(), cap_tempfile::ambient_authority())?;
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"test image one");
        let other = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"test image two");
        let recipe = ImageRecipe {
            config: OciImageConfig::default(),
            layers: Vec::new(),
        };
        let bytes = serde_json::to_vec(&recipe)?;
        let mut signed = ring::hmac::sign(&key, &bytes).as_ref().to_vec();
        signed.extend(bytes);
        dir.write("manifest", &signed)?;
        assert!(read_recipe(&dir, "manifest", &key).is_some());
        assert!(read_recipe(&dir, "manifest", &other).is_none());
        signed.push(b' ');
        dir.write("manifest", signed)?;
        assert!(read_recipe(&dir, "manifest", &key).is_none());
        Ok(())
    }

    fn layer(entries: &[(&str, tar::EntryType, u32, &str)]) -> Result<Vec<u8>> {
        let mut tar = tar::Builder::new(Vec::new());
        for &(name, kind, mode, value) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(mode);
            let data = if kind.is_symlink() || kind.is_hard_link() {
                header.set_link_name(value)?;
                &[][..]
            } else {
                value.as_bytes()
            };
            header.set_size(data.len() as u64);
            tar.append_data(&mut header, name, data)?;
        }
        Ok(tar.into_inner()?)
    }

    #[test]
    fn portable_layers_preserve_linux_links_modes_and_whiteouts() -> Result<()> {
        use tar::EntryType::{Directory, Link, Regular, Symlink};
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("rootfs");
        fs::create_dir(&root)?;
        let metadata = ImageMetadata::new(temp.path().join("metadata"));
        let lower = layer(&[
            ("usr/bin/tool", Regular, 0o751, "tool"),
            ("bin", Symlink, 0o777, "/usr/bin"),
            ("usr/bin/alias", Symlink, 0o777, "tool"),
            ("tmp", Directory, 0o1777, ""),
            ("tmp/stale", Symlink, 0o777, "missing"),
            ("tmp/nested/lower", Regular, 0o600, "lower"),
            ("old", Symlink, 0o777, "unused"),
        ])?;
        unpack_layer_tar(
            &lower[..],
            &root,
            Some(&metadata),
            &mut ExtractBudget::default(),
        )?;
        let upper = layer(&[
            ("bin/copy", Link, 0o644, "usr/bin/tool"),
            ("bin/alias", Regular, 0o640, "regular now"),
            ("tmp/nested/new", Regular, 0o600, "upper"),
            ("tmp/.wh..wh..opq", Regular, 0, ""),
            (".wh.old", Regular, 0, ""),
        ])?;
        unpack_layer_tar(
            &upper[..],
            &root,
            Some(&metadata),
            &mut ExtractBudget::default(),
        )?;
        assert_eq!(fs::read_to_string(root.join("bin"))?, "/usr/bin");
        assert_eq!(fs::read(root.join("usr/bin/copy"))?, b"tool");
        assert_eq!(metadata.mode(Path::new("usr/bin/copy"))?, Some(0o751));
        assert_eq!(metadata.mode(Path::new("usr/bin/alias"))?, Some(0o640));
        assert_eq!(metadata.mode(Path::new("bin"))?, Some(LINK_MODE));
        assert_eq!(metadata.mode(Path::new("tmp"))?, Some(0o1777));
        assert_eq!(fs::read(root.join("tmp/nested/new"))?, b"upper");
        for removed in ["old", "tmp/stale", "tmp/nested/lower"] {
            assert!(!root.join(removed).exists());
            assert_eq!(metadata.mode(Path::new(removed))?, None);
        }
        let nested = format!("{}module.py", "packages/".repeat(32));
        let data = layer(&[(&nested, Regular, 0o640, "source")])?;
        unpack_layer_tar(
            &data[..],
            &root,
            Some(&metadata),
            &mut ExtractBudget::default(),
        )?;
        assert_eq!(fs::read(root.join(&nested))?, b"source");
        assert_eq!(metadata.mode(Path::new(&nested))?, Some(0o640));
        Ok(())
    }

    #[test]
    fn parses_docker_and_oci_image_refs() {
        let a = parse_image_ref("alpine:3.21").unwrap();
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repository, "library/alpine");
        assert_eq!(a.reference, "3.21");

        let b = parse_image_ref("python").unwrap();
        assert_eq!(b.registry, "registry-1.docker.io");
        assert_eq!(b.repository, "library/python");
        assert_eq!(b.reference, "latest");

        let c = parse_image_ref("ghcr.io/njannasch/app:v1.2").unwrap();
        assert_eq!(c.registry, "ghcr.io");
        assert_eq!(c.repository, "njannasch/app");
        assert_eq!(c.reference, "v1.2");
    }

    #[test]
    fn layer_limits_accumulate_across_the_image() -> Result<()> {
        let root = tempfile::tempdir()?;
        let data = layer(&[("note", tar::EntryType::Regular, 0o600, "hi")])?;
        let mut budget = ExtractBudget {
            entries: 2,
            decoded: 2 * data.len() as u64 - 1,
            ..ExtractBudget::default()
        };
        unpack_layer_tar(&data[..], root.path(), None, &mut budget)?;
        assert_eq!(budget.entries, 1);
        assert!(unpack_layer_tar(&data[..], root.path(), None, &mut budget).is_err());
        let mut budget = ExtractBudget {
            file_bytes: 1,
            ..ExtractBudget::default()
        };
        assert!(unpack_layer_tar(&data[..], root.path(), None, &mut budget).is_err());
        Ok(())
    }

    #[test]
    fn windows_reserved_device_stems_are_detected() {
        for name in [
            "CON", "con", "prn.txt", "AUX.env", "nul", "COM1", "com9.log", "LPT1", "lpt9.bin",
        ] {
            assert!(is_windows_reserved_stem(name.as_bytes()), "{name}");
        }
        for name in ["console", "COM0", "LPT0", "COM10", "null", "normal.txt"] {
            assert!(!is_windows_reserved_stem(name.as_bytes()), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn offline_boot_rejects_an_older_windows_cache_without_link_metadata() -> Result<()> {
        let cache = tempfile::tempdir()?;
        // This is the cache key written by v0.10.0 for linux/arm64 Alpine 3.21.
        let legacy = cache.path().join("oci/28d62e8ff35b2bedbbbaf09e");
        fs::create_dir_all(legacy.join("rootfs"))?;
        fs::write(legacy.join(".ready"), "alpine:3.21\n")?;
        let error = fetch_oci_rootfs("alpine:3.21", "arm64", cache.path(), true).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Fetch it once without offline mode")
        );
        assert!(legacy.join(".ready").is_file());
        Ok(())
    }
}

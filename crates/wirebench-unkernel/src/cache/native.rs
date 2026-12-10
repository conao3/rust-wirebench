//! Authenticate native code independently of its configurable cache directory.
use ring::hmac;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use wasmtime::{Engine, Module};

const MAGIC: &[u8; 5] = b"UKCW2";
const MAX_MODULE_BYTES: u64 = 256 << 20;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::user_key;

fn regular_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NOFOLLOW | libc::O_NONBLOCK,
    );
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    Ok(file)
}

// Keep the signing key outside the artifact cache. Racing first-time writers
// publish it without replacement, then all read the same winning key.
#[cfg(unix)]
fn user_key() -> io::Result<hmac::Key> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let home = std::env::home_dir()
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("user home unavailable"))?;
    let dir = home.join(".unkernel-rs");
    let uid = unsafe { libc::geteuid() }; // geteuid has no preconditions.
    let meta = fs::metadata(&home)?;
    if meta.uid() != uid || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other("user home is not private to its owner"));
    }
    if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "private key directory permissions required",
        ));
    }
    let path = dir.join("native-cache-v1.key");
    let mut file = match regular_file(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut secret = [0; 32];
            SystemRandom::new()
                .fill(&mut secret)
                .map_err(|_| io::Error::other("OS entropy unavailable"))?;
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            tmp.write_all(&secret)?;
            match tmp.persist_noclobber(&path) {
                Ok(file) => {
                    drop(file);
                }
                Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.error),
            }
            regular_file(&path)?
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("private key file permissions required"));
    }
    if meta.len() != 32 {
        return Err(io::Error::other("invalid cache key"));
    }
    let mut secret = [0; 32];
    file.read_exact(&mut secret)?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &secret))
}

#[cfg(not(any(unix, windows)))]
fn user_key() -> io::Result<hmac::Key> {
    Err(io::Error::other("no private cache key store for this host"))
}

pub(super) fn key_for(path: &Path) -> Option<hmac::Key> {
    static USER_KEY: OnceLock<Option<hmac::Key>> = OnceLock::new();
    let key = USER_KEY.get_or_init(|| user_key().ok()).as_ref()?;
    // The basename encodes the Wasm digest, runtime ABI, architecture and flags.
    let derived = hmac::sign(key, path.file_name()?.as_encoded_bytes());
    Some(hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()))
}

pub(super) fn load(engine: &Engine, path: &Path, key: &hmac::Key) -> Option<Module> {
    let mut file = regular_file(path).ok()?;
    let mut magic = [0; MAGIC.len()];
    file.read_exact(&mut magic).ok()?;
    if &magic != MAGIC {
        return None;
    }
    let mut tag = [0; 32];
    file.read_exact(&mut tag).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_MODULE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_MODULE_BYTES {
        return None;
    }
    hmac::verify(key, &bytes, &tag).ok()?;
    // SAFETY: these exact, privately owned bytes were serialized by this host
    // for the selected kernel. Nothing from a writable cache is memory mapped.
    unsafe { Module::deserialize(engine, &bytes) }.ok()
}

pub(super) fn store(path: &Path, key: &hmac::Key, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > MAX_MODULE_BYTES {
        return Err(io::Error::other("compiled kernel too large"));
    }
    let mut file = tempfile::NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| io::Error::other("missing parent"))?,
    )?;
    file.write_all(MAGIC)?;
    file.write_all(hmac::sign(key, bytes).as_ref())?;
    file.write_all(bytes)?;
    file.persist(path)?;
    Ok(())
}

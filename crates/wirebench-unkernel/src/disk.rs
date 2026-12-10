//! Block device abstraction (`wda` read-only distro image, `wdb` persistent writable ext4
//! overlay disk) and native `KWSPARS1` (optional gzip) sparse disk template unpacker.

use crate::snapshot::SnapshotBytes;
use flate2::bufread::GzDecoder;
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use wasmtime::error::Context;
use wasmtime::{Result, bail};

pub(crate) fn file_read_exact_at(file: &File, dst: &mut [u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(dst, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut pos = 0usize;
        while pos < dst.len() {
            let n = file.seek_read(&mut dst[pos..], off + pos as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading block device",
                ));
            }
            pos += n;
        }
        Ok(())
    }
}

fn file_write_all_at(file: &File, src: &[u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(src, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut pos = 0usize;
        while pos < src.len() {
            let n = file.seek_write(&src[pos..], off + pos as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write to block device",
                ));
            }
            pos += n;
        }
        Ok(())
    }
}

fn erofs_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EROFS)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "read-only disk")
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn DeviceIoControl(
        h_device: *mut core::ffi::c_void,
        dw_io_control_code: u32,
        lp_in_buffer: *const core::ffi::c_void,
        n_in_buffer_size: u32,
        lp_out_buffer: *mut core::ffi::c_void,
        n_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> i32;
}

#[cfg(windows)]
pub(crate) fn mark_sparse(file: &File) {
    use std::os::windows::io::AsRawHandle;
    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        );
    }
}

pub const F_RO: u32 = 1;
pub const F_FLUSH: u32 = 2;
pub const F_DISCARD: u32 = 4;
pub const F_WRITE_ZEROES: u32 = 8;

const KWSPARSE_MAGIC: &[u8; 8] = b"KWSPARS1";
const KWSPARSE_HEADER: usize = 24;
const COW_BLOCK_SIZE: usize = 4096;

/// Create a sparse ext4 disk file at `dest` from a bundled `unkernel.datadisk` (`KWSPARS1`,
/// gzipped or raw). Written atomically via a temporary sibling file.
pub fn create_disk_from_kwsparse(dest: &Path, raw_or_gz: &[u8]) -> Result<u64> {
    if raw_or_gz.is_empty() {
        bail!("bundle contains no unkernel.datadisk template");
    }
    if raw_or_gz.starts_with(&[0x1f, 0x8b]) {
        let mut gz = GzDecoder::new(raw_or_gz.take(64 * 1024));
        if gz.header().is_none() {
            bail!("invalid or oversized gzip disk header");
        }
        gz.get_mut().set_limit(u64::MAX);
        let (file, size) = unpack_sparse(dest, &mut gz)?;
        if !gz.into_inner().into_inner().is_empty() {
            bail!("trailing gzip disk data");
        }
        file.persist(dest)?;
        Ok(size)
    } else {
        let (file, size) = unpack_sparse(dest, &mut &*raw_or_gz)?;
        file.persist(dest)?;
        Ok(size)
    }
}

fn unpack_sparse(dest: &Path, reader: &mut impl Read) -> Result<(tempfile::NamedTempFile, u64)> {
    let mut header = [0; KWSPARSE_HEADER];
    reader.read_exact(&mut header)?;
    if &header[..8] != KWSPARSE_MAGIC {
        bail!("not a KWSPARS1 disk template");
    }
    let size = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let block = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    let count = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
    if size == 0
        || size > MAX_SNAPSHOT_DISK_SIZE
        || !(512..=1 << 20).contains(&block)
        || !block.is_power_of_two()
        || count as u64 > size / block as u64
        || count > (256 << 20) / block
    {
        bail!("invalid or oversized sparse disk geometry");
    }
    let mut offsets = Vec::new();
    offsets.try_reserve_exact(count)?;
    for _ in 0..count {
        let mut bytes = [0; 8];
        reader.read_exact(&mut bytes)?;
        let index = u64::from_le_bytes(bytes);
        if index >= size / block as u64 || offsets.last().is_some_and(|&last| index <= last) {
            bail!("invalid sparse disk index");
        }
        offsets.push(index);
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(windows)]
    mark_sparse(file.as_file());
    file.as_file().set_len(size)?;
    let mut buf = vec![0; block];
    for index in offsets {
        reader.read_exact(&mut buf)?;
        file_write_all_at(file.as_file(), &buf, index * block as u64)?;
    }
    if reader.read(&mut [0])? != 0 {
        bail!("trailing sparse disk bytes");
    }
    file.as_file().sync_all()?;
    Ok((file, size))
}

const SNAPSHOT_CHUNK_SIZE: usize = 1 << 20;
const MAX_SNAPSHOT_DISK_SIZE: u64 = 64 << 30;
const MAX_SNAPSHOT_BASE_BYTES: u64 = 4 << 30;
const MAX_SNAPSHOT_DIRTY_BLOCKS: usize = (256 << 20) / COW_BLOCK_SIZE;

type DirtyBlocks = HashMap<u64, Arc<[u8; COW_BLOCK_SIZE]>>;

#[cfg(windows)]
fn disk_data_ranges(file: &File, size: u64) -> Option<Vec<Range<u64>>> {
    use std::os::windows::io::AsRawHandle;
    const FSCTL_QUERY_ALLOCATED_RANGES: u32 = 0x0009_40CF;
    let request = [0i64, i64::try_from(size).ok()?];
    let mut ranges = vec![[0i64; 2]; 4096];
    let mut returned = 0;
    // SAFETY: The request and output are buffers of FILE_ALLOCATED_RANGE_BUFFER pairs.
    let status = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_QUERY_ALLOCATED_RANGES,
            request.as_ptr().cast(),
            size_of_val(&request) as u32,
            ranges.as_mut_ptr().cast(),
            size_of_val(ranges.as_slice()) as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if status == 0 {
        return None;
    }
    let count = returned as usize / size_of::<[i64; 2]>();
    ranges
        .get(..count)?
        .iter()
        .map(|&[start, len]| {
            let start = u64::try_from(start).ok()?;
            let end = start.checked_add(u64::try_from(len).ok()?)?.min(size);
            Some(start..end)
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn disk_data_ranges(file: &File, size: u64) -> Option<Vec<Range<u64>>> {
    use std::os::fd::AsRawFd;
    let size = libc::off_t::try_from(size).ok()?;
    let mut offset = 0;
    let mut ranges = Vec::new();
    while offset < size {
        // SAFETY: file owns the descriptor. Offset lookups do not alter file data.
        let start = unsafe { libc::lseek(file.as_raw_fd(), offset, libc::SEEK_DATA) };
        if start < 0 {
            return (io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO))
                .then_some(ranges);
        }
        let end = unsafe { libc::lseek(file.as_raw_fd(), start, libc::SEEK_HOLE) }.min(size);
        if end <= start {
            return None;
        }
        ranges.push(start as u64..end as u64);
        offset = end;
    }
    Some(ranges)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn disk_data_ranges(_file: &File, _size: u64) -> Option<Vec<Range<u64>>> {
    None
}

fn snapshot_base_file(size: u64) -> io::Result<File> {
    let file = tempfile::tempfile();
    #[cfg(target_os = "linux")]
    let file = file.or_else(|error| {
        use std::os::fd::FromRawFd;
        if error.kind() != io::ErrorKind::PermissionDenied {
            return Err(error);
        }
        // A Landlock-restricted caller can allocate an anonymous file without a path grant.
        // SAFETY: memfd_create receives a valid C string and returns an owned descriptor.
        let fd = unsafe { libc::memfd_create(c"unkernel-snapshot".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was created successfully above and ownership passes to File.
        Ok(unsafe { File::from_raw_fd(fd) })
    });
    let file = file?;
    #[cfg(windows)]
    mark_sparse(&file);
    file.set_len(size)?;
    Ok(file)
}

fn visit_disk_data<E>(
    file: &File,
    size: u64,
    from_io: impl Fn(io::Error) -> E,
    mut visit: impl FnMut(u64, &[u8]) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    let mut buffer = vec![0; SNAPSHOT_CHUNK_SIZE];
    let zeros = vec![0; SNAPSHOT_CHUNK_SIZE];
    let chunk_size = SNAPSHOT_CHUNK_SIZE as u64;
    let mut ranges =
        disk_data_ranges(file, size).unwrap_or_else(|| std::iter::once(0..size).collect());
    ranges.sort_unstable_by_key(|range| range.start);
    let mut next_chunk = 0;
    for range in ranges {
        let first = (range.start / chunk_size * chunk_size).max(next_chunk);
        for offset in (first..range.end).step_by(SNAPSHOT_CHUNK_SIZE) {
            let count = (size - offset).min(chunk_size) as usize;
            let data = &mut buffer[..count];
            file_read_exact_at(file, data, offset).map_err(&from_io)?;
            if *data != zeros[..count] {
                visit(offset, data)?;
            }
            next_chunk = offset.saturating_add(chunk_size);
        }
    }
    Ok(())
}

struct SparseSnapshotBase<'a> {
    file: &'a File,
    size: u64,
}

impl Serialize for SparseSnapshotBase<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(None)?;
        let mut remaining = MAX_SNAPSHOT_BASE_BYTES;
        visit_disk_data(
            self.file,
            self.size,
            serde::ser::Error::custom,
            |offset, bytes| {
                remaining = remaining.checked_sub(bytes.len() as u64).ok_or_else(|| {
                    serde::ser::Error::custom("snapshot base disk exceeds its archive budget")
                })?;
                sequence.serialize_element(&(offset, bytes))
            },
        )?;
        sequence.end()
    }
}

#[derive(Deserialize)]
struct PortableDiskSnapshot {
    size: u64,
    #[serde(deserialize_with = "deserialize_dirty_blocks")]
    dirty_blocks: DirtyBlocks,
    #[serde(default)]
    base_data: Option<ImportedBaseDisk>,
}

fn deserialize_dirty_blocks<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<DirtyBlocks, D::Error> {
    struct DirtyBlocksVisitor;

    impl<'de> Visitor<'de> for DirtyBlocksVisitor {
        type Value = DirtyBlocks;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a sequence of dirty disk blocks")
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut blocks = DirtyBlocks::new();
            while let Some((index, SnapshotBytes(bytes))) =
                seq.next_element::<(u64, SnapshotBytes<COW_BLOCK_SIZE>)>()?
            {
                if blocks.len() == MAX_SNAPSHOT_DIRTY_BLOCKS {
                    return Err(A::Error::custom(
                        "snapshot dirty disk blocks exceed their archive budget",
                    ));
                }
                let block: [u8; COW_BLOCK_SIZE] = bytes
                    .try_into()
                    .map_err(|_| A::Error::custom("invalid snapshot dirty block length"))?;
                if index >= MAX_SNAPSHOT_DISK_SIZE / COW_BLOCK_SIZE as u64
                    || blocks.insert(index, Arc::new(block)).is_some()
                {
                    return Err(A::Error::custom(
                        "invalid or duplicate snapshot dirty block index",
                    ));
                }
            }
            Ok(blocks)
        }
    }

    deserializer.deserialize_seq(DirtyBlocksVisitor)
}

struct ImportedBaseDisk {
    file: File,
    end: u64,
    has_partial_chunk: bool,
}

impl<'de> Deserialize<'de> for ImportedBaseDisk {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct BaseDiskVisitor;

        impl<'de> Visitor<'de> for BaseDiskVisitor {
            type Value = ImportedBaseDisk;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of sparse base disk chunks")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let file = snapshot_base_file(0).map_err(A::Error::custom)?;
                let mut end = 0;
                let mut has_partial_chunk = false;
                let mut remaining = MAX_SNAPSHOT_BASE_BYTES;
                while let Some((offset, SnapshotBytes(bytes))) =
                    seq.next_element::<(u64, SnapshotBytes<SNAPSHOT_CHUNK_SIZE>)>()?
                {
                    if offset < end
                        || has_partial_chunk
                        || !offset.is_multiple_of(SNAPSHOT_CHUNK_SIZE as u64)
                        || bytes.is_empty()
                    {
                        return Err(A::Error::custom("invalid snapshot base data range"));
                    }
                    end = offset
                        .checked_add(bytes.len() as u64)
                        .filter(|&end| end <= MAX_SNAPSHOT_DISK_SIZE)
                        .ok_or_else(|| {
                            A::Error::custom("snapshot base data exceeds disk size limit")
                        })?;
                    remaining = remaining.checked_sub(bytes.len() as u64).ok_or_else(|| {
                        A::Error::custom("snapshot base disk exceeds its archive budget")
                    })?;
                    file_write_all_at(&file, &bytes, offset).map_err(A::Error::custom)?;
                    has_partial_chunk = bytes.len() < SNAPSHOT_CHUNK_SIZE;
                }
                Ok(ImportedBaseDisk {
                    file,
                    end,
                    has_partial_chunk,
                })
            }
        }

        deserializer.deserialize_seq(BaseDiskVisitor)
    }
}

/// Cloneable snapshot of an owned disk image and its 4 KiB COW overlay.
#[derive(Clone)]
pub struct DiskSnapshot {
    /// Path of the source disk. Archives created before embedded bases use this path to reopen it.
    pub base_path: PathBuf,
    pub size: u64,
    base_file: Option<Arc<File>>,
    dirty_blocks: DirtyBlocks,
}

impl Serialize for DiskSnapshot {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if self.size > MAX_SNAPSHOT_DISK_SIZE || self.dirty_blocks.len() > MAX_SNAPSHOT_DIRTY_BLOCKS
        {
            return Err(serde::ser::Error::custom(
                "snapshot disk exceeds its archive budget",
            ));
        }
        let mut dirty: Vec<(u64, &[u8])> = self
            .dirty_blocks
            .iter()
            .map(|(&idx, blk)| (idx, blk.as_slice()))
            .collect();
        dirty.sort_by_key(|(idx, _)| *idx);
        let base = self.base_file.as_deref().map(|file| SparseSnapshotBase {
            file,
            size: self.size,
        });
        let mut fields = serializer.serialize_struct("DiskSnapshot", 4)?;
        fields.serialize_field("base_path", &self.base_path)?;
        fields.serialize_field("size", &self.size)?;
        fields.serialize_field("dirty_blocks", &dirty)?;
        fields.serialize_field("base_data", &base)?;
        fields.end()
    }
}

impl<'de> Deserialize<'de> for DiskSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let p = PortableDiskSnapshot::deserialize(deserializer)?;
        if p.size > MAX_SNAPSHOT_DISK_SIZE {
            return Err(D::Error::custom("snapshot disk exceeds its size limit"));
        }
        if p.dirty_blocks
            .keys()
            .any(|&index| index >= p.size.div_ceil(COW_BLOCK_SIZE as u64))
        {
            return Err(D::Error::custom("snapshot dirty block is outside the disk"));
        }
        let base_file = if let Some(base) = p.base_data {
            if base.end > p.size || (base.has_partial_chunk && base.end != p.size) {
                return Err(D::Error::custom("invalid snapshot base data range"));
            }
            base.file.set_len(p.size).map_err(D::Error::custom)?;
            Some(Arc::new(base.file))
        } else {
            // Older archives reference a disk by path.
            None
        };
        Ok(Self {
            base_path: PathBuf::new(),
            size: p.size,
            base_file,
            dirty_blocks: p.dirty_blocks,
        })
    }
}

impl std::fmt::Debug for DiskSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskSnapshot")
            .field("base_path", &self.base_path)
            .field("size", &self.size)
            .field("dirty_blocks", &self.dirty_blocks.len())
            .finish()
    }
}

impl DiskSnapshot {
    pub(crate) fn with_runtime_backing(&self, backing: Option<&Path>) -> Result<Self> {
        if self.base_file.is_none() && backing.is_none() {
            bail!("snapshot without an embedded disk image needs a configured data disk");
        }
        let mut snapshot = self.clone();
        snapshot.base_path = backing.map_or_else(PathBuf::new, Path::to_path_buf);
        Ok(snapshot)
    }

    pub fn dirty_block_count(&self) -> usize {
        self.dirty_blocks.len()
    }

    pub fn dirty_bytes(&self) -> usize {
        self.dirty_blocks.len() * COW_BLOCK_SIZE
    }
}

/// Host block device backing `/dev/wda`, `/dev/wdb`, etc.
pub struct BlockDevice {
    base_path: PathBuf,
    file: Arc<File>,
    private_base: bool,
    direct_writes: Mutex<()>,
    pub size: u64,
    pub read_only: bool,
    /// When `Some`, writes go to an in-memory 4 KiB copy-on-write overlay and never mutate `file`.
    cow: Option<Mutex<DirtyBlocks>>,
}

impl BlockDevice {
    pub fn open_readonly(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open disk {}", path.display()))?;
        Self::from_readonly_file(path, Arc::new(file))
    }

    pub(crate) fn from_readonly_file(path: &Path, file: Arc<File>) -> Result<Self> {
        let size = file.metadata()?.len();
        Ok(Self {
            base_path: path.to_path_buf(),
            file,
            private_base: false,
            direct_writes: Mutex::new(()),
            size,
            read_only: true,
            cow: None,
        })
    }

    /// Open a persistent data disk (read-write, read-only, or in-memory snapshot COW).
    pub fn open_data_disk(path: &Path, read_only: bool, snapshot_cow: bool) -> Result<Self> {
        if read_only || snapshot_cow {
            let file = File::open(path).with_context(|| format!("open disk {}", path.display()))?;
            let size = file.metadata()?.len();
            Ok(Self {
                base_path: path.to_path_buf(),
                file: Arc::new(file),
                private_base: false,
                direct_writes: Mutex::new(()),
                size,
                read_only: read_only && !snapshot_cow,
                cow: if snapshot_cow {
                    Some(Mutex::new(HashMap::new()))
                } else {
                    None
                },
            })
        } else {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| format!("open writable disk {}", path.display()))?;
            let size = file.metadata()?.len();
            Ok(Self {
                base_path: path.to_path_buf(),
                file: Arc::new(file),
                private_base: false,
                direct_writes: Mutex::new(()),
                size,
                read_only: false,
                cow: None,
            })
        }
    }

    /// Open a writable COW [`BlockDevice`] seeded from an existing [`DiskSnapshot`].
    /// Never mutates `snap.base_path`; further writes stay isolated to this branch.
    pub fn from_snapshot(snap: &DiskSnapshot) -> Result<Self> {
        let file = match &snap.base_file {
            Some(file) => Arc::clone(file),
            None => {
                let file = File::open(&snap.base_path).with_context(|| {
                    format!("open snapshot base disk {}", snap.base_path.display())
                })?;
                if file.metadata()?.len() != snap.size {
                    bail!("snapshot base disk size does not match the archive");
                }
                Arc::new(file)
            }
        };
        Ok(Self {
            base_path: snap.base_path.clone(),
            file,
            private_base: snap.base_file.is_some(),
            direct_writes: Mutex::new(()),
            size: snap.size,
            read_only: false,
            cow: Some(Mutex::new(snap.dirty_blocks.clone())),
        })
    }

    /// Capture this device's current state. Branches share the captured base file.
    pub fn snapshot(&self) -> Result<DiskSnapshot> {
        let _writes = self.direct_writes.lock().unwrap();
        let dirty_blocks = self
            .cow
            .as_ref()
            .map_or_else(HashMap::new, |overlay| overlay.lock().unwrap().clone());
        let base_file = if self.private_base {
            Arc::clone(&self.file)
        } else {
            if !self.read_only && self.cow.is_none() {
                self.file.sync_data()?;
            }
            let file = snapshot_base_file(self.size)?;
            visit_disk_data(
                &self.file,
                self.size,
                |error| error,
                |offset, bytes| file_write_all_at(&file, bytes, offset),
            )?;
            Arc::new(file)
        };
        Ok(DiskSnapshot {
            base_path: self.base_path.clone(),
            size: self.size,
            base_file: Some(base_file),
            dirty_blocks,
        })
    }

    pub fn flags(&self) -> u32 {
        if self.read_only {
            F_RO
        } else {
            F_FLUSH | F_DISCARD | F_WRITE_ZEROES
        }
    }

    pub fn read_at(&self, mut off: u64, mut dst: &mut [u8]) -> std::io::Result<()> {
        if let Some(cow_mu) = &self.cow {
            let cow = cow_mu.lock().unwrap();
            while !dst.is_empty() {
                let blk_idx = off / COW_BLOCK_SIZE as u64;
                let in_blk = (off % COW_BLOCK_SIZE as u64) as usize;
                let take = (COW_BLOCK_SIZE - in_blk).min(dst.len());
                if let Some(blk) = cow.get(&blk_idx) {
                    dst[..take].copy_from_slice(&blk[in_blk..in_blk + take]);
                } else {
                    file_read_exact_at(&self.file, &mut dst[..take], off)?;
                }
                off += take as u64;
                dst = &mut dst[take..];
            }
            Ok(())
        } else {
            file_read_exact_at(&self.file, dst, off)
        }
    }

    pub fn write_at(&self, off: u64, src: &[u8]) -> std::io::Result<()> {
        if self.read_only {
            return Err(erofs_error());
        }
        if let Some(cow_mu) = &self.cow {
            let mut cow = cow_mu.lock().unwrap();
            self.check_write_range(off, src.len() as u64, Some(&cow))?;
            self.write_cow(&mut cow, off, src)?;
            Ok(())
        } else {
            let _writes = self.direct_writes.lock().unwrap();
            self.check_write_range(off, src.len() as u64, None)?;
            file_write_all_at(&self.file, src, off)
        }
    }

    pub(crate) fn write_segments(
        &self,
        mut offset: u64,
        bytes: u64,
        segments: &[Range<usize>],
        mut read: impl FnMut(usize, &mut [u8]),
    ) -> io::Result<()> {
        if self.read_only {
            return Err(erofs_error());
        }
        let mut cow = self.cow.as_ref().map(|overlay| overlay.lock().unwrap());
        self.check_write_range(offset, bytes, cow.as_deref())?;
        let _direct = cow.is_none().then(|| self.direct_writes.lock().unwrap());
        let mut buf = vec![0; bytes.min(65536) as usize];
        for range in segments {
            for addr in range.clone().step_by(65536) {
                let count = (range.end - addr).min(buf.len());
                let chunk = &mut buf[..count];
                read(addr, chunk);
                if let Some(cow) = &mut cow {
                    self.write_cow(cow, offset, chunk)?;
                } else {
                    file_write_all_at(&self.file, chunk, offset)?;
                }
                offset += count as u64;
            }
        }
        Ok(())
    }

    fn write_cow(&self, cow: &mut DirtyBlocks, mut off: u64, mut src: &[u8]) -> io::Result<()> {
        while !src.is_empty() {
            let blk_idx = off / COW_BLOCK_SIZE as u64;
            let in_blk = (off % COW_BLOCK_SIZE as u64) as usize;
            let take = (COW_BLOCK_SIZE - in_blk).min(src.len());
            let entry = match cow.entry(blk_idx) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    let mut buf = Box::new([0u8; COW_BLOCK_SIZE]);
                    let blk_off = blk_idx * COW_BLOCK_SIZE as u64;
                    let valid_len =
                        ((self.size.saturating_sub(blk_off)) as usize).min(COW_BLOCK_SIZE);
                    if valid_len > 0 {
                        file_read_exact_at(&self.file, &mut buf[..valid_len], blk_off)?;
                    }
                    v.insert(Arc::from(buf))
                }
            };
            Arc::make_mut(entry)[in_blk..in_blk + take].copy_from_slice(&src[..take]);
            off += take as u64;
            src = &src[take..];
        }
        Ok(())
    }

    fn check_write_range(&self, off: u64, len: u64, cow: Option<&DirtyBlocks>) -> io::Result<()> {
        let end = off
            .checked_add(len)
            .filter(|&end| end <= self.size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write outside disk"))?;
        if let Some(cow) = cow
            && len != 0
        {
            let first = off / COW_BLOCK_SIZE as u64;
            let last = (end - 1) / COW_BLOCK_SIZE as u64;
            let count = last - first + 1;
            let room = MAX_SNAPSHOT_DIRTY_BLOCKS - cow.len();
            if count > MAX_SNAPSHOT_DIRTY_BLOCKS as u64
                || (count > room as u64
                    && (first..=last)
                        .filter(|i| !cow.contains_key(i))
                        .take(room + 1)
                        .count()
                        > room)
            {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "disk overlay is full",
                ));
            }
        }
        Ok(())
    }

    pub fn flush(&self) -> std::io::Result<()> {
        if self.read_only || self.cow.is_some() {
            return Ok(());
        }
        self.file.sync_data()
    }

    pub fn write_zeroes(&self, mut off: u64, mut len: u64) -> std::io::Result<()> {
        if self.read_only {
            return Err(erofs_error());
        }
        let mut cow = self.cow.as_ref().map(|cow| cow.lock().unwrap());
        self.check_write_range(off, len, cow.as_deref())?;
        let _direct = cow.is_none().then(|| self.direct_writes.lock().unwrap());
        let zeros = [0u8; 65536];
        while len > 0 {
            let n = len.min(zeros.len() as u64) as usize;
            if let Some(cow) = &mut cow {
                self.write_cow(cow, off, &zeros[..n])?;
            } else {
                file_write_all_at(&self.file, &zeros[..n], off)?;
            }
            off += n as u64;
            len -= n as u64;
        }
        Ok(())
    }

    pub fn discard(&self, off: u64, len: u64) -> std::io::Result<()> {
        if self.read_only {
            return Err(erofs_error());
        }
        self.check_write_range(off, len, None)?;
        if self.cow.is_some() {
            return self.write_zeroes(off, len);
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            let _writes = self.direct_writes.lock().unwrap();
            let rc = unsafe {
                libc::fallocate(
                    self.file.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    off as libc::off_t,
                    len as libc::off_t,
                )
            };
            if rc == 0 {
                return Ok(());
            }
        }
        self.write_zeroes(off, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_template_checks_geometry_and_preserves_existing_disk_on_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("disk");
        let mut raw = KWSPARSE_MAGIC.to_vec();
        raw.extend(512u64.to_le_bytes());
        raw.extend(512u32.to_le_bytes());
        raw.extend(1u32.to_le_bytes());
        raw.extend(0u64.to_le_bytes());
        raw.extend([7; 512]);
        assert_eq!(create_disk_from_kwsparse(&path, &raw)?, 512);
        raw.push(0);
        assert!(create_disk_from_kwsparse(&path, &raw).is_err());
        assert_eq!(fs::read(&path)?, [7; 512]);
        Ok(())
    }

    #[test]
    fn overlay_quota_failure_leaves_existing_blocks_intact() -> Result<()> {
        let temp = tempfile::NamedTempFile::new()?;
        let size = (MAX_SNAPSHOT_DIRTY_BLOCKS as u64 + 1) * COW_BLOCK_SIZE as u64;
        temp.as_file().set_len(size)?;
        let disk = BlockDevice::open_data_disk(temp.path(), false, true)?;
        disk.write_at(0, b"saved")?;
        for error in [disk.discard(0, size), disk.write_zeroes(0, size)] {
            assert_eq!(error.unwrap_err().kind(), io::ErrorKind::StorageFull);
        }
        let mut data = [0; 5];
        disk.read_at(0, &mut data)?;
        assert_eq!(&data, b"saved");
        assert_eq!(disk.cow.as_ref().unwrap().lock().unwrap().len(), 1);
        Ok(())
    }

    #[test]
    fn snapshot_keeps_disk_contents_when_backing_file_changes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("base.ext4");
        let size = (SNAPSHOT_CHUNK_SIZE * 2 + 5) as u64;
        File::create(&path)?.set_len(size)?;
        let disk = BlockDevice::open_data_disk(&path, false, false)?;
        disk.write_at(size - 5, b"saved")?;
        let snapshot = disk.snapshot()?;
        disk.write_at(size - 5, b"newer")?;
        drop(disk);
        fs::remove_file(path)?;

        let branch = BlockDevice::from_snapshot(&snapshot)?;
        let mut bytes = [0; 5];
        branch.read_at(size - 5, &mut bytes)?;
        assert_eq!(&bytes, b"saved");

        let archive = serde_json::to_vec(&snapshot)?;
        let restored: DiskSnapshot = serde_json::from_slice(&archive)?;
        let branch = BlockDevice::from_snapshot(&restored)?;
        branch.read_at(size - 5, &mut bytes)?;
        assert_eq!(&bytes, b"saved");
        branch.read_at(SNAPSHOT_CHUNK_SIZE as u64, &mut bytes)?;
        assert_eq!(bytes, [0; 5]);
        Ok(())
    }

    #[test]
    fn disk_archive_restores_overlay_and_rebases_legacy_path() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("disk.ext4");
        File::create(&path)?.set_len(COW_BLOCK_SIZE as u64)?;
        let disk = BlockDevice::open_data_disk(&path, false, true)?;
        disk.write_at(0, b"state")?;
        let snapshot = disk.snapshot()?;
        let mut archive = serde_json::to_value(&snapshot)?;
        let restored: DiskSnapshot = serde_json::from_value(archive.clone())?;
        let mut bytes = [0; 5];
        BlockDevice::from_snapshot(&restored)?.read_at(0, &mut bytes)?;
        assert_eq!(&bytes, b"state");

        archive.as_object_mut().unwrap().remove("base_data");
        let legacy: DiskSnapshot = serde_json::from_value(archive)?;
        let disk = BlockDevice::from_snapshot(&legacy.with_runtime_backing(Some(&path))?)?;
        disk.read_at(0, &mut bytes)?;
        assert_eq!(&bytes, b"state");
        Ok(())
    }

    mod properties {
        use super::*;
        use hegel::{TestCase, generators as gs};

        #[hegel::test(test_cases = 128)]
        fn disk_snapshots_isolate_parent_and_sibling_edits(tc: TestCase) {
            let tail = tc.draw(gs::integers::<usize>().min_value(1).max_value(128));
            let len = 2 * COW_BLOCK_SIZE + tail;
            let seed = tc.draw(gs::integers::<u8>().min_value(1));
            let base = vec![seed; len];
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("base.ext4");
            fs::write(&path, &base).unwrap();
            let parent = BlockDevice::open_data_disk(&path, false, true).unwrap();
            let mut model = base.clone();

            let edits = tc.draw(gs::integers::<usize>().min_value(1).max_value(12));
            for _ in 0..edits {
                let boundary = tc.draw(gs::integers::<usize>().min_value(1).max_value(2));
                let before = tc.draw(gs::integers::<usize>().max_value(32));
                let offset = boundary * COW_BLOCK_SIZE - before;
                let bytes = tc.draw(gs::binary().min_size(1).max_size((len - offset).min(96)));
                let range = offset..offset + bytes.len();
                if tc.draw(gs::booleans()) {
                    parent.discard(offset as u64, bytes.len() as u64).unwrap();
                    model[range].fill(0);
                } else {
                    parent.write_at(offset as u64, &bytes).unwrap();
                    model[range].copy_from_slice(&bytes);
                }
            }
            let read = |disk: &BlockDevice| {
                let mut bytes = vec![0; len];
                disk.read_at(0, &mut bytes).unwrap();
                bytes
            };
            assert_eq!(read(&parent), model);

            let snapshot = parent.snapshot().unwrap();
            let offset = tc.draw(gs::integers::<usize>().max_value(len - 1));
            let parent_byte = model[offset].wrapping_add(1);
            parent.write_at(offset as u64, &[parent_byte]).unwrap();
            let archived = serde_json::to_vec(&snapshot).unwrap();
            let restored: DiskSnapshot = serde_json::from_slice(&archived).unwrap();
            let branch = BlockDevice::from_snapshot(&restored).unwrap();
            let sibling = BlockDevice::from_snapshot(&restored).unwrap();
            assert_eq!(read(&branch), model);

            let branch_byte = model[offset].wrapping_add(2);
            branch.write_at(offset as u64, &[branch_byte]).unwrap();
            assert_eq!(read(&sibling), model);
            assert_eq!(read(&BlockDevice::from_snapshot(&restored).unwrap()), model);
            let mut parent_model = model.clone();
            parent_model[offset] = parent_byte;
            assert_eq!(read(&parent), parent_model);
            model[offset] = branch_byte;
            assert_eq!(read(&branch), model);
            assert_eq!(fs::read(path).unwrap(), base);
        }
    }
}

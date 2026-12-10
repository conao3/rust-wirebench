use super::{EFBIG, ENOSPC, io_to_errno};
use crate::disk::file_read_exact_at;
use crate::snapshot::SnapshotBytes;
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Arc;

pub(super) const WORKSPACE_DATA_LIMIT: usize = 128 << 20;
const BLOCK_SIZE: usize = 4096;
const MAX_FILE_LEN: u64 = i64::MAX as u64;
pub(super) const WORKSPACE_BLOCK_LIMIT: usize = WORKSPACE_DATA_LIMIT / BLOCK_SIZE;

type Blocks = BTreeMap<u64, Arc<[u8; BLOCK_SIZE]>>;

/// File length and initialized blocks are independent. Cloned workspaces share blocks until their
/// contents diverge.
#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct CowFile {
    pub(super) len: u64,
    #[serde(serialize_with = "serialize_blocks")]
    blocks: Blocks,
}

impl CowFile {
    pub(super) fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub(super) fn from_backing(file: &File, len: u64, budget: usize) -> Result<Self, u32> {
        if len > WORKSPACE_DATA_LIMIT as u64 {
            return Err(ENOSPC);
        }
        let mut data = Self {
            len,
            ..Self::default()
        };
        for offset in (0..len).step_by(BLOCK_SIZE) {
            let mut block = [0; BLOCK_SIZE];
            let count = (len - offset).min(BLOCK_SIZE as u64) as usize;
            file_read_exact_at(file, &mut block[..count], offset).map_err(io_to_errno)?;
            if block.iter().any(|&byte| byte != 0) {
                if data.block_count() == budget {
                    return Err(ENOSPC);
                }
                data.blocks
                    .insert(offset / BLOCK_SIZE as u64, Arc::new(block));
            }
        }
        Ok(data)
    }

    pub(super) fn truncate(&mut self, len: u64) -> Result<(), u32> {
        if len > MAX_FILE_LEN {
            return Err(EFBIG);
        }
        if len < self.len {
            self.blocks.split_off(&len.div_ceil(BLOCK_SIZE as u64));
            let tail = (len % BLOCK_SIZE as u64) as usize;
            if tail != 0
                && let Some(block) = self.blocks.get_mut(&(len / BLOCK_SIZE as u64))
            {
                Arc::make_mut(block)[tail..].fill(0);
            }
        }
        self.len = len;
        Ok(())
    }

    pub(super) fn write_at(
        &mut self,
        mut offset: u64,
        mut src: &[u8],
        budget: usize,
    ) -> Result<(), u32> {
        if src.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(src.len() as u64)
            .filter(|&end| end <= MAX_FILE_LEN)
            .ok_or(EFBIG)?;
        let first = offset / BLOCK_SIZE as u64;
        let last = (end - 1) / BLOCK_SIZE as u64;
        let missing = (last - first + 1) as usize - self.blocks.range(first..=last).count();
        if missing > budget {
            return Err(ENOSPC);
        }
        while !src.is_empty() {
            let block = self
                .blocks
                .entry(offset / BLOCK_SIZE as u64)
                .or_insert_with(|| Arc::new([0; BLOCK_SIZE]));
            let start = (offset % BLOCK_SIZE as u64) as usize;
            let count = (BLOCK_SIZE - start).min(src.len());
            Arc::make_mut(block)[start..start + count].copy_from_slice(&src[..count]);
            offset += count as u64;
            src = &src[count..];
        }
        self.len = self.len.max(end);
        Ok(())
    }

    pub(super) fn read_at(&self, mut offset: u64, dst: &mut [u8]) -> usize {
        let count = self.len.saturating_sub(offset).min(dst.len() as u64) as usize;
        let mut dst = &mut dst[..count];
        while !dst.is_empty() {
            let start = (offset % BLOCK_SIZE as u64) as usize;
            let take = (BLOCK_SIZE - start).min(dst.len());
            if let Some(block) = self.blocks.get(&(offset / BLOCK_SIZE as u64)) {
                dst[..take].copy_from_slice(&block[start..start + take]);
            } else {
                dst[..take].fill(0);
            }
            offset += take as u64;
            dst = &mut dst[take..];
        }
        count
    }

    pub(super) fn read_all(&self) -> Result<Vec<u8>, u32> {
        if self.len > WORKSPACE_DATA_LIMIT as u64 {
            return Err(EFBIG);
        }
        let mut data = vec![0; self.len as usize];
        self.read_at(0, &mut data);
        Ok(data)
    }

    pub(super) fn matches_backing(&self, mut file: File) -> io::Result<bool> {
        if file.metadata()?.len() != self.len {
            return Ok(false);
        }
        let mut backing = [0; BLOCK_SIZE];
        let mut data = [0; BLOCK_SIZE];
        for offset in (0..self.len).step_by(BLOCK_SIZE) {
            let count = self.read_at(offset, &mut data);
            file.read_exact(&mut backing[..count])?;
            if data[..count] != backing[..count] {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn write_to(&self, mut file: &File) -> io::Result<()> {
        #[cfg(windows)]
        crate::disk::mark_sparse(file);
        file.set_len(self.len)?;
        for (&index, block) in &self.blocks {
            let offset = index * BLOCK_SIZE as u64;
            let count = (self.len - offset).min(BLOCK_SIZE as u64) as usize;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(&block[..count])?;
        }
        Ok(())
    }
}

fn serialize_blocks<S: Serializer>(blocks: &Blocks, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_map(blocks.iter().map(|(index, block)| {
        let count = block
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |end| end + 1);
        (index, &block[..count])
    }))
}

fn deserialize_blocks<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Blocks, D::Error> {
    struct BlocksVisitor;

    impl<'de> Visitor<'de> for BlocksVisitor {
        type Value = Blocks;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("sparse workspace file blocks")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Blocks, A::Error> {
            let mut blocks = Blocks::new();
            while let Some(index) = map.next_key()? {
                if blocks.len() == WORKSPACE_BLOCK_LIMIT || blocks.contains_key(&index) {
                    return Err(A::Error::custom(
                        "too many or duplicate workspace file blocks",
                    ));
                }
                let SnapshotBytes(bytes) = map.next_value::<SnapshotBytes<BLOCK_SIZE>>()?;
                let mut block = [0; BLOCK_SIZE];
                block[..bytes.len()].copy_from_slice(&bytes);
                blocks.insert(index, Arc::new(block));
            }
            Ok(blocks)
        }
    }

    deserializer.deserialize_map(BlocksVisitor)
}

impl<'de> Deserialize<'de> for CowFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct SparseFile {
            len: u64,
            #[serde(deserialize_with = "deserialize_blocks")]
            blocks: Blocks,
        }

        struct FileVisitor;

        impl<'de> Visitor<'de> for FileVisitor {
            type Value = CowFile;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a sparse workspace file or a legacy byte array")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<CowFile, A::Error> {
                let SparseFile { len, mut blocks } =
                    SparseFile::deserialize(MapAccessDeserializer::new(map))?;
                if len > MAX_FILE_LEN
                    || blocks
                        .last_key_value()
                        .is_some_and(|(&index, _)| index >= len.div_ceil(BLOCK_SIZE as u64))
                {
                    return Err(A::Error::custom("invalid sparse workspace file range"));
                }
                let tail = (len % BLOCK_SIZE as u64) as usize;
                if tail != 0
                    && let Some(block) = blocks.get_mut(&(len / BLOCK_SIZE as u64))
                {
                    Arc::make_mut(block)[tail..].fill(0);
                }
                Ok(CowFile { len, blocks })
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<CowFile, A::Error> {
                let mut file = CowFile::default();
                let mut block = [0; BLOCK_SIZE];
                let mut count = 0;
                while let Some(byte) = seq.next_element::<u8>()? {
                    if file.len == WORKSPACE_DATA_LIMIT as u64 {
                        return Err(A::Error::custom(
                            "legacy workspace file exceeds its archive budget",
                        ));
                    }
                    block[count] = byte;
                    count += 1;
                    file.len += 1;
                    if count == BLOCK_SIZE {
                        if block.iter().any(|&byte| byte != 0) {
                            file.blocks
                                .insert((file.len - 1) / BLOCK_SIZE as u64, Arc::new(block));
                        }
                        block.fill(0);
                        count = 0;
                    }
                }
                if count != 0 && block[..count].iter().any(|&byte| byte != 0) {
                    file.blocks
                        .insert(file.len / BLOCK_SIZE as u64, Arc::new(block));
                }
                Ok(file)
            }
        }

        deserializer.deserialize_any(FileVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_file_keeps_holes_across_snapshot_and_commit() -> wasmtime::Result<()> {
        let mut file = CowFile::default();
        let end = 2 << 20;
        file.truncate(end).unwrap();
        assert_eq!(file.block_count(), 0);
        file.write_at(end - 4, b"data", 1).unwrap();
        assert_eq!(file.block_count(), 1);
        let archive = serde_json::to_vec(&file)?;
        let mut restored: CowFile = serde_json::from_slice(&archive)?;
        let mut tail = [0; 8];
        assert_eq!(restored.read_at(end - 8, &mut tail), 8);
        assert_eq!(&tail, b"\0\0\0\0data");
        restored.truncate(end - 2).unwrap();
        restored.truncate(end).unwrap();
        assert_eq!(restored.read_at(end - 4, &mut tail[..4]), 4);
        assert_eq!(&tail[..4], b"da\0\0");

        let backing = tempfile::tempfile()?;
        restored.write_to(&backing)?;
        assert_eq!(backing.metadata()?.len(), end);
        file_read_exact_at(&backing, &mut tail, end - 8)?;
        assert_eq!(&tail, b"\0\0\0\0da\0\0");
        Ok(())
    }

    #[test]
    fn quota_preserves_file_contents_and_legacy_arrays_load() -> wasmtime::Result<()> {
        let mut legacy: CowFile = serde_json::from_str("[17,42,0]")?;
        assert_eq!(legacy.write_at(BLOCK_SIZE as u64, b"a", 0), Err(ENOSPC));
        assert_eq!(legacy.read_all(), Ok(vec![17, 42, 0]));
        legacy.write_at(2, &[1], 0).unwrap();
        assert_eq!(legacy.read_all(), Ok(vec![17, 42, 1]));
        Ok(())
    }

    mod properties {
        use super::*;
        use hegel::{TestCase, generators as gs};

        #[hegel::test(test_cases = 128)]
        fn sparse_edits_match_a_dense_file(tc: TestCase) {
            let mut file = CowFile::default();
            let mut model = Vec::new();
            let edits = tc.draw(gs::integers::<usize>().min_value(1).max_value(16));
            for _ in 0..edits {
                let page = tc.draw(gs::integers::<usize>().max_value(3));
                let shift = tc.draw(gs::integers::<usize>().max_value(64));
                let offset = (page * BLOCK_SIZE + shift).saturating_sub(32);
                if tc.draw(gs::booleans()) {
                    file.truncate(offset as u64).unwrap();
                    model.resize(offset, 0);
                } else {
                    let bytes = tc.draw(gs::binary().max_size(96));
                    file.write_at(offset as u64, &bytes, WORKSPACE_BLOCK_LIMIT)
                        .unwrap();
                    if !bytes.is_empty() {
                        let end = offset + bytes.len();
                        model.resize(model.len().max(end), 0);
                        model[offset..end].copy_from_slice(&bytes);
                    }
                }

                let start = offset.saturating_sub(16);
                let width = tc.draw(gs::integers::<usize>().max_value(128));
                let mut actual = vec![0xa5; width];
                let count = file.read_at(start as u64, &mut actual);
                let first = start.min(model.len());
                let end = (first + width).min(model.len());
                assert_eq!(count, end - first);
                assert_eq!(&actual[..count], &model[first..end]);
                assert!(actual[count..].iter().all(|&byte| byte == 0xa5));
                assert_eq!(file.len, model.len() as u64);
            }

            assert_eq!(file.read_all().unwrap(), model);
            let encoded = serde_json::to_vec(&file).unwrap();
            let restored: CowFile = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(restored.read_all().unwrap(), model);
        }

        #[hegel::test(test_cases = 128)]
        fn a_write_over_quota_is_atomic(tc: TestCase) {
            let page = tc.draw(gs::integers::<u64>().max_value(3));
            let last_byte = (page + 1) * BLOCK_SIZE as u64 - 1;
            let initial = tc.draw(gs::integers::<u8>());
            let tail = tc.draw(gs::binary().min_size(1).max_size(96));
            let mut edit = vec![!initial];
            edit.extend(tail);

            let mut file = CowFile::default();
            file.write_at(last_byte, &[initial], 1).unwrap();
            let original = file.read_all().unwrap();
            assert_eq!(file.write_at(last_byte, &edit, 0), Err(ENOSPC));
            assert_eq!(file.block_count(), 1);
            assert_eq!(file.read_all().unwrap(), original);
        }
    }
}

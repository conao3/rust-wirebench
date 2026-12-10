use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::fmt;
use std::io::{self, Read, Write};

// JSON byte arrays can use four decoded bytes per disk or workspace byte.
const MAX_ARCHIVE_BYTES: u64 = 20 << 30;
const MAX_QUOTED_BYTES: usize = 16 << 20;

pub(crate) struct SnapshotArchive<T> {
    inner: T,
    remaining: u64,
    quoted_remaining: usize,
    in_string: bool,
    escaped: bool,
}

impl<T> SnapshotArchive<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            remaining: MAX_ARCHIVE_BYTES,
            quoted_remaining: MAX_QUOTED_BYTES,
            in_string: false,
            escaped: false,
        }
    }

    fn charge(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot exceeds its decoded size limit",
                )
            })?;
        while !bytes.is_empty() {
            if !self.in_string {
                let Some(start) = bytes.iter().position(|&byte| byte == b'"') else {
                    break;
                };
                bytes = &bytes[start + 1..];
                self.in_string = true;
                self.charge_quoted(1)?;
                continue;
            }
            if self.escaped {
                self.escaped = false;
                self.charge_quoted(1)?;
                bytes = &bytes[1..];
                continue;
            }
            let special = bytes.iter().position(|&byte| matches!(byte, b'"' | b'\\'));
            let Some(index) = special else {
                self.charge_quoted(bytes.len())?;
                break;
            };
            self.escaped = bytes[index] == b'\\';
            self.in_string = self.escaped;
            self.charge_quoted(index + 1)?;
            bytes = &bytes[index + 1..];
        }
        Ok(())
    }

    fn charge_quoted(&mut self, count: usize) -> io::Result<()> {
        self.quoted_remaining = self.quoted_remaining.checked_sub(count).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot text exceeds its archive budget",
            )
        })?;
        Ok(())
    }
}

impl<T: Read> Read for SnapshotArchive<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        self.charge(&buf[..count])?;
        Ok(count)
    }
}

impl<T: Write> Write for SnapshotArchive<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.charge(buf)?;
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Read a JSON byte array with a limit enforced during deserialization.
pub(crate) struct SnapshotBytes<const LIMIT: usize>(pub Vec<u8>);

impl<'de, const LIMIT: usize> Deserialize<'de> for SnapshotBytes<LIMIT> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor<const LIMIT: usize>;

        impl<'de, const LIMIT: usize> Visitor<'de> for BytesVisitor<LIMIT> {
            type Value = SnapshotBytes<LIMIT>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a byte array of at most {LIMIT} bytes")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element()? {
                    if bytes.len() == LIMIT {
                        return Err(A::Error::custom("snapshot byte array exceeds its limit"));
                    }
                    bytes.push(byte);
                }
                Ok(SnapshotBytes(bytes))
            }
        }

        deserializer.deserialize_seq(BytesVisitor::<LIMIT>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_counts_escaped_text_across_reads() -> io::Result<()> {
        let mut archive = SnapshotArchive::new(io::sink());
        archive.quoted_remaining = 6;
        archive.write_all(b"[\"a\\")?;
        archive.write_all(b"\"b\",42]")?;
        assert_eq!(archive.quoted_remaining, 0);
        assert!(archive.write_all(b"\"x\"").is_err());
        Ok(())
    }

    #[test]
    fn chunk_reader_enforces_byte_array_limit() -> serde_json::Result<()> {
        let SnapshotBytes(data) = serde_json::from_str::<SnapshotBytes<3>>("[11,22,33]")?;
        assert_eq!(data, [11, 22, 33]);
        assert!(serde_json::from_str::<SnapshotBytes<3>>("[11,22,33,44]").is_err());
        Ok(())
    }

    mod properties {
        use super::*;
        use hegel::{TestCase, generators as gs};

        #[hegel::test(test_cases = 128)]
        fn quoted_archive_budget_is_independent_of_read_boundaries(tc: TestCase) {
            let strings = tc.draw(gs::vecs(gs::text().max_size(24)).max_size(8));
            let numbers = tc.draw(gs::vecs(gs::integers::<u16>()).max_size(8));
            let expected = serde_json::to_vec(&(&strings, &numbers)).unwrap();
            let quoted = strings
                .iter()
                .map(|value| serde_json::to_string(value).unwrap().len())
                .sum();
            let chunk_size = tc.draw(gs::integers::<usize>().min_value(1).max_value(32));
            let mut input = SnapshotArchive::new(&expected[..]);
            input.quoted_remaining = quoted;

            let mut actual = Vec::new();
            let mut chunk = vec![0; chunk_size];
            loop {
                let read = input.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                actual.extend_from_slice(&chunk[..read]);
            }
            assert_eq!(actual, expected);
            assert_eq!(input.quoted_remaining, 0);
        }
    }
}

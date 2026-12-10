//! Host-side HTTPS forensic inspection for `unkernel-rs`.
//!
//! Provides two complementary, pure-Rust decryption engines:
//!
//! 1. **Method 1 — Zero-Touch Host-Side VMI TLS Key Extraction ([`VmiTlsInspector`]):**
//!    Extracts live TLS 1.3 and TLS 1.2 session keys directly from `wasmtime::SharedMemory`
//!    without injecting any CA certificate, modifying the guest filesystem, or breaking
//!    certificate pinning.
//!    - **Pass 1 (`client_random` anchor):** Scans `SharedMemory` for the exact 32-byte
//!      `ClientHello.random` observed on the wire, then verifies candidate `traffic_secret`
//!      (TLS 1.3) or `master_secret` (TLS 1.2) windows in the surrounding struct memory
//!      mathematically against the captured encrypted AEAD record (zero false positives).
//!      Optionally writes standard Wireshark `SSLKEYLOGFILE` lines on the host.
//!    - **Pass 2 (*FindAES* round-key schedule fallback):** For runtimes that wipe
//!      `client_random` after handshake, scans `SharedMemory` for algebraically valid
//!      AES-128 (176 B) / AES-256 (240 B) expanded round-key schedules and verifies nearby
//!      IV candidates against the captured GCM record.
//!
//! 2. **Method 2 — Opt-In Transparent Host TLS MITM Proxy ([`MitmCa`] + [`MitmSession`]):**
//!    Generates an ephemeral per-VM ECDSA P-256 Root CA (`rcgen`) and dynamically signs per-SNI
//!    leaf certificates, terminating guest TLS and re-encrypting upstream via Sans-I/O
//!    `rustls::ServerConnection` + `rustls::ClientConnection`. Works across every cipher and
//!    runtime (OpenSSL, Go, Rust, Python, Node) with zero scanning overhead.

use crate::monitor::extract_http_request;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, SanType};
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use ring::hmac;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme,
};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wasmtime::{Result, SharedMemory, format_err};

// ---------------------------------------------------------------------------
// Shared plaintext summary helpers
// ---------------------------------------------------------------------------

/// Maximum plaintext preview bytes stored in a single `net.tls_decrypted` audit event.
const MAX_PREVIEW_BYTES: usize = 2048;

/// Format a compact HTTP summary (request line or status line) and sanitized lossy preview.
pub fn summarize_tls_plaintext(data: &[u8]) -> (Option<String>, String) {
    let http_summary = if let Some((method, path, host)) = extract_http_request(data) {
        Some(match host {
            Some(h) => format!("{method} {path} (Host: {h})"),
            None => format!("{method} {path}"),
        })
    } else if data.starts_with(b"HTTP/1.") || data.starts_with(b"HTTP/2") {
        let end = data
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(data.len().min(120));
        std::str::from_utf8(&data[..end])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let take = data.len().min(MAX_PREVIEW_BYTES);
    let preview = String::from_utf8_lossy(&data[..take]).into_owned();
    (http_summary, preview)
}

/// Check whether `data` starts with a TLS Handshake (`0x16`) `ClientHello` (`0x01`) record.
pub fn looks_like_tls_client_hello(data: &[u8]) -> bool {
    data.len() >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01
}

/// Extract the 32-byte `ClientHello.random` from a TLS ClientHello record.
pub fn extract_client_random(data: &[u8]) -> Option<[u8; 32]> {
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
        return None;
    }
    let mut rnd = [0u8; 32];
    rnd.copy_from_slice(&data[11..43]);
    Some(rnd)
}

/// Parsed fields from a TLS `ServerHello` handshake message.
#[derive(Debug, Clone, Copy)]
pub struct ServerHelloInfo {
    pub server_random: [u8; 32],
    pub cipher_suite: u16,
    pub is_tls13: bool,
}

/// Extract `server_random`, `cipher_suite`, and TLS 1.3 version indicator from a `ServerHello`
/// handshake message payload (starting at handshake header byte `0x02`).
pub fn parse_server_hello_handshake(hs: &[u8]) -> Option<ServerHelloInfo> {
    if hs.len() < 40 || hs[0] != 0x02 {
        return None;
    }
    let msg_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let end = (4 + msg_len).min(hs.len());
    if end < 40 {
        return None;
    }
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&hs[6..38]);
    let mut p = 38;
    if p >= end {
        return None;
    }
    let sid_len = hs[p] as usize;
    p += 1 + sid_len;
    if p + 3 > end {
        return None;
    }
    let cipher_suite = u16::from_be_bytes([hs[p], hs[p + 1]]);
    p += 3; // cipher_suite (2) + compression_method (1)

    let mut is_tls13 = matches!(cipher_suite, 0x1301..=0x1305);
    if p + 2 <= end {
        let ext_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2;
        let ext_end = (p + ext_len).min(end);
        while p + 4 <= ext_end {
            let etype = u16::from_be_bytes([hs[p], hs[p + 1]]);
            let elen = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
            p += 4;
            if p + elen > ext_end {
                break;
            }
            // supported_versions (0x002b): 2-byte selected version 0x0304 == TLS 1.3
            if etype == 0x002b && elen == 2 && hs[p] == 0x03 && hs[p + 1] == 0x04 {
                is_tls13 = true;
            }
            p += elen;
        }
    }

    Some(ServerHelloInfo {
        server_random,
        cipher_suite,
        is_tls13,
    })
}

// ---------------------------------------------------------------------------
// Method 1: Zero-Touch Host-Side VMI SharedMemory TLS Key Extraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherKind {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherKind {
    fn from_suite(suite: u16) -> Option<Self> {
        match suite {
            0x1301 | 0xc02f | 0xc02b | 0x009c => Some(Self::Aes128GcmSha256),
            0x1302 | 0xc030 | 0xc02c | 0x009d => Some(Self::Aes256GcmSha384),
            0x1303 | 0xcca8 | 0xcca9 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }
}

/// RFC 8446 Section 7.1 `HKDF-Expand-Label(Secret, Label, "", Length)` for `Length <= hash_len`.
fn tls13_hkdf_expand_label(
    cipher: CipherKind,
    secret: &[u8],
    label: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty transcript context
    info.push(1); // HKDF counter = 0x01 (out_len <= 32 <= hash_len)
    let key = hmac::Key::new(cipher.hmac_alg(), secret);
    let tag = hmac::sign(&key, &info);
    tag.as_ref()[..out_len].to_vec()
}

/// RFC 5246 Section 5 TLS 1.2 `P_hash` PRF expansion.
fn tls12_prf(
    cipher: CipherKind,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let key = hmac::Key::new(cipher.hmac_alg(), secret);
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac::sign(&key, &label_seed).as_ref().to_vec();
    while out.len() < out_len {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&a);
        ctx.update(&label_seed);
        let block = ctx.sign();
        let need = (out_len - out.len()).min(block.as_ref().len());
        out.extend_from_slice(&block.as_ref()[..need]);
        a = hmac::sign(&key, &a).as_ref().to_vec();
    }
    out
}

fn xor_iv_seq(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= sb[i];
    }
    nonce
}

#[derive(Clone)]
struct TrafficKey {
    cipher: CipherKind,
    is_tls13: bool,
    key_bytes: Vec<u8>,
    /// 12-byte IV for TLS 1.3 & TLS 1.2 ChaCha20; 4-byte fixed IV (padded) for TLS 1.2 AES-GCM.
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKey {
    fn from_tls13_secret(cipher: CipherKind, secret: &[u8]) -> Self {
        let key_bytes = tls13_hkdf_expand_label(cipher, secret, b"key", cipher.key_len());
        let iv_vec = tls13_hkdf_expand_label(cipher, secret, b"iv", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec[..12]);
        Self {
            cipher,
            is_tls13: true,
            key_bytes,
            iv,
            seq: 0,
        }
    }

    fn from_tls12_master(
        cipher: CipherKind,
        master_secret: &[u8],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> (Self, Self) {
        let key_len = cipher.key_len();
        let iv_len = if cipher == CipherKind::ChaCha20Poly1305Sha256 {
            12
        } else {
            4
        };
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(server_random);
        seed[32..].copy_from_slice(client_random);
        let block = tls12_prf(
            cipher,
            master_secret,
            b"key expansion",
            &seed,
            2 * key_len + 2 * iv_len,
        );
        let c_key = block[0..key_len].to_vec();
        let s_key = block[key_len..2 * key_len].to_vec();
        let mut c_iv = [0u8; 12];
        let mut s_iv = [0u8; 12];
        c_iv[..iv_len].copy_from_slice(&block[2 * key_len..2 * key_len + iv_len]);
        s_iv[..iv_len].copy_from_slice(&block[2 * key_len + iv_len..2 * key_len + 2 * iv_len]);
        (
            Self {
                cipher,
                is_tls13: false,
                key_bytes: c_key,
                iv: c_iv,
                seq: 0,
            },
            Self {
                cipher,
                is_tls13: false,
                key_bytes: s_key,
                iv: s_iv,
                seq: 0,
            },
        )
    }

    /// Decrypt one TLS record `(header[5], payload)` at explicit sequence number `seq`.
    /// Returns `(inner_content_type, plaintext)`.
    fn decrypt_record_at(
        &self,
        header: &[u8; 5],
        payload: &[u8],
        seq: u64,
    ) -> Option<(u8, Vec<u8>)> {
        let unbound = UnboundKey::new(self.cipher.aead_alg(), &self.key_bytes).ok()?;
        let aead_key = LessSafeKey::new(unbound);

        if self.is_tls13 {
            if payload.len() < 17 {
                return None;
            }
            let nonce_bytes = xor_iv_seq(&self.iv, seq);
            let mut buf = payload.to_vec();
            let plain = aead_key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(&header[..]),
                    &mut buf,
                )
                .ok()?;
            // Strip trailing zero padding per RFC 8446 Section 5.4
            let mut end = plain.len();
            while end > 0 && plain[end - 1] == 0 {
                end -= 1;
            }
            if end == 0 {
                return None;
            }
            let inner_type = plain[end - 1];
            Some((inner_type, plain[..end - 1].to_vec()))
        } else if self.cipher == CipherKind::ChaCha20Poly1305Sha256 {
            if payload.len() < 16 {
                return None;
            }
            let plain_len = (payload.len() - 16) as u16;
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&seq.to_be_bytes());
            aad[8] = header[0];
            aad[9] = header[1];
            aad[10] = header[2];
            aad[11..13].copy_from_slice(&plain_len.to_be_bytes());
            let nonce_bytes = xor_iv_seq(&self.iv, seq);
            let mut buf = payload.to_vec();
            let plain = aead_key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(&aad[..]),
                    &mut buf,
                )
                .ok()?;
            Some((header[0], plain.to_vec()))
        } else {
            // TLS 1.2 AES-GCM: 8-byte explicit nonce prefix + ciphertext + 16-byte tag
            if payload.len() < 24 {
                return None;
            }
            let plain_len = (payload.len() - 24) as u16;
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&seq.to_be_bytes());
            aad[8] = header[0];
            aad[9] = header[1];
            aad[10] = header[2];
            aad[11..13].copy_from_slice(&plain_len.to_be_bytes());
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[0..4].copy_from_slice(&self.iv[0..4]);
            nonce_bytes[4..12].copy_from_slice(&payload[0..8]);
            let mut buf = payload[8..].to_vec();
            let plain = aead_key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(&aad[..]),
                    &mut buf,
                )
                .ok()?;
            Some((header[0], plain.to_vec()))
        }
    }

    fn decrypt_next(&mut self, header: &[u8; 5], payload: &[u8]) -> Option<(u8, Vec<u8>)> {
        let res = self.decrypt_record_at(header, payload, self.seq)?;
        self.seq = self.seq.wrapping_add(1);
        Some(res)
    }
}

/// Reassembles framed TLS records from arbitrary TCP stream chunks.
#[derive(Default)]
struct TlsRecordFramer {
    buf: Vec<u8>,
}

impl TlsRecordFramer {
    fn push(&mut self, data: &[u8]) -> Vec<([u8; 5], Vec<u8>)> {
        self.buf.extend_from_slice(data);
        let mut records = Vec::new();
        while self.buf.len() >= 5 {
            let ct = self.buf[0];
            if !matches!(ct, 0x14..=0x17) || self.buf[1] != 0x03 {
                // Not valid TLS framing; drop buffer to stop wasting memory
                self.buf.clear();
                break;
            }
            let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
            if len > 18_432 {
                self.buf.clear();
                break;
            }
            if self.buf.len() < 5 + len {
                break;
            }
            let mut hdr = [0u8; 5];
            hdr.copy_from_slice(&self.buf[0..5]);
            let payload = self.buf[5..5 + len].to_vec();
            self.buf.drain(..5 + len);
            records.push((hdr, payload));
        }
        records
    }
}

/// Shared host context for Method 1 VMI `SharedMemory` TLS key extraction.
struct ScanBudget {
    window: Instant,
    attempts: usize,
    cursor: usize,
}

pub struct VmiTlsContext {
    scans: Mutex<ScanBudget>,
    memory: SharedMemory,
    memory_bytes: usize,
    keylog_file: Option<Arc<Mutex<File>>>,
}

impl VmiTlsContext {
    pub fn new(
        memory: SharedMemory,
        memory_bytes: usize,
        keylog_file: Option<Arc<Mutex<File>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            scans: Mutex::new(ScanBudget {
                window: Instant::now(),
                attempts: 0,
                cursor: 0,
            }),
            memory,
            memory_bytes,
            keylog_file,
        })
    }

    // Admit at most one scan at a time across every connection and both directions.
    fn admit(&self) -> Option<std::sync::MutexGuard<'_, ScanBudget>> {
        let mut budget = self.scans.try_lock().ok()?;
        if budget.window.elapsed() >= Duration::from_secs(2) {
            budget.window = Instant::now();
            budget.attempts = 0;
        }
        if budget.attempts >= 6 {
            return None;
        }
        budget.attempts += 1;
        Some(budget)
    }

    fn random_locations(
        &self,
        random: &[u8; 32],
        budget: &mut ScanBudget,
        deadline: Instant,
    ) -> Vec<usize> {
        const CHUNK: usize = 1 << 20;
        let size = self.memory_bytes.min(self.memory.data().len());
        let mut found = Vec::new();
        let mut visited = 0;
        while visited < size.min(128 << 20) && Instant::now() < deadline {
            let at = budget.cursor;
            let Some(buf) = self.read_slice(at, CHUNK + 31) else {
                break;
            };
            let take = CHUNK.min(size - at);
            found.extend(
                match_offsets(&buf, random, 32 - found.len())
                    .into_iter()
                    .map(|pos| at + pos),
            );
            budget.cursor = (at + take) % size;
            visited += take;
            if found.len() == 32 {
                break;
            }
        }
        found
    }

    fn read_slice(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        let data = self.memory.data();
        let limit = self.memory_bytes.min(data.len());
        if addr >= limit || len == 0 {
            return None;
        }
        let end = addr.saturating_add(len).min(limit);
        let mut out = vec![0u8; end - addr];
        for (i, b) in out.iter_mut().enumerate() {
            unsafe {
                *b = AtomicU8::from_ptr(data[addr + i].get()).load(Ordering::Relaxed);
            }
        }
        Some(out)
    }

    fn write_keylog(&self, label: &str, client_random: &[u8; 32], secret: &[u8]) {
        let Some(f) = &self.keylog_file else { return };
        let line = format!(
            "{label} {} {}\n",
            hex_lower(client_random),
            hex_lower(secret)
        );
        if let Ok(mut guard) = f.lock() {
            let _ = guard.write_all(line.as_bytes());
            let _ = guard.flush();
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Find all byte offsets in `haystack` equal to the 32-byte `needle` using a fast 8-byte prefilter.
pub fn find_32byte_matches(haystack: &[u8], needle: &[u8; 32]) -> Vec<usize> {
    match_offsets(haystack, needle, usize::MAX)
}

fn match_offsets(haystack: &[u8], needle: &[u8; 32], cap: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    if haystack.len() < 32 {
        return hits;
    }
    let first8 = u64::from_ne_bytes(needle[0..8].try_into().unwrap());
    let b0 = needle[0];
    let limit = haystack.len() - 32;
    let mut i = 0;
    while i <= limit {
        if haystack[i] == b0 {
            let cand8 = u64::from_ne_bytes(haystack[i..i + 8].try_into().unwrap());
            if cand8 == first8 && &haystack[i..i + 32] == needle {
                hits.push(i);
                if hits.len() == cap {
                    break;
                }
                i += 32;
                continue;
            }
        }
        i += 1;
    }
    hits
}

// Standard AES S-Box & Rcon for Pass 2 (*FindAES*) key-schedule scanning.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u32; 10] = [
    0x0100_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
    0x8000_0000,
    0x1b00_0000,
    0x3600_0000,
];

#[inline]
fn aes_sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes();
    u32::from_be_bytes([
        AES_SBOX[b[0] as usize],
        AES_SBOX[b[1] as usize],
        AES_SBOX[b[2] as usize],
        AES_SBOX[b[3] as usize],
    ])
}

/// Scan a memory image for algebraically valid AES-128 (176-byte) or AES-256 (240-byte)
/// expanded round-key schedules (both big-endian and little-endian `u32` word layouts, as used
/// by OpenSSL, Go, and `ring`). Returns `(offset_in_mem, raw_key_bytes)`.
pub fn scan_aes_key_schedules(mem: &[u8], key_len: usize) -> Vec<(usize, Vec<u8>)> {
    let mut found = Vec::new();
    let sched_bytes = if key_len == 16 { 176 } else { 240 };
    if !matches!(key_len, 16 | 32) || mem.len() < sched_bytes {
        return found;
    }
    let nk = key_len / 4; // 4 or 8
    let total_words = sched_bytes / 4; // 44 or 60
    let limit = mem.len() - sched_bytes;

    for off in (0..=limit).step_by(4) {
        for &le_words in &[true, false] {
            let read_w = |idx: usize| -> u32 {
                let p = off + idx * 4;
                let bytes: [u8; 4] = mem[p..p + 4].try_into().unwrap();
                if le_words {
                    u32::from_le_bytes(bytes)
                } else {
                    u32::from_be_bytes(bytes)
                }
            };
            let w0 = read_w(0);
            let w1 = read_w(1);
            let w_last = read_w(nk - 1);
            if w0 == 0 && w1 == 0 && w_last == 0 {
                continue;
            }
            // Fast 2-word algebraic prefilter eliminates >99.99999% of RAM immediately
            let exp_nk = w0 ^ aes_sub_word(w_last.rotate_left(8)) ^ AES_RCON[0];
            if read_w(nk) != exp_nk {
                continue;
            }
            if read_w(nk + 1) != (w1 ^ exp_nk) {
                continue;
            }
            // Verify full remaining round-key schedule
            let mut prev = read_w(nk + 1);
            let mut ok = true;
            for i in (nk + 2)..total_words {
                let mut temp = prev;
                if i % nk == 0 {
                    temp = aes_sub_word(temp.rotate_left(8)) ^ AES_RCON[(i / nk) - 1];
                } else if nk == 8 && i % nk == 4 {
                    temp = aes_sub_word(temp);
                }
                let expected = read_w(i - nk) ^ temp;
                let actual = read_w(i);
                if actual != expected {
                    ok = false;
                    break;
                }
                prev = actual;
            }
            if ok {
                let mut key = Vec::with_capacity(key_len);
                for idx in 0..nk {
                    key.extend_from_slice(&read_w(idx).to_be_bytes());
                }
                found.push((off, key));
                if found.len() == 32 {
                    return found;
                }
                break;
            }
        }
    }
    found
}

/// Per-connection zero-touch VMI TLS passive decryptor.
pub struct VmiTlsInspector {
    ctx: Arc<VmiTlsContext>,
    tx_framer: TlsRecordFramer,
    rx_framer: TlsRecordFramer,
    client_random: Option<[u8; 32]>,
    server_info: Option<ServerHelloInfo>,
    tx_key: Option<TrafficKey>,
    rx_key: Option<TrafficKey>,
    /// Memory addresses where `client_random` and the verified TX secret were located (speeds up RX key lookup to <0.1 ms).
    client_random_addrs: Vec<usize>,
    tx_secret_addr: Option<usize>,
    /// Encrypted TX `0x17` records queued until we lock onto `client_application_traffic_secret_0`.
    pending_tx_app: Vec<([u8; 5], Vec<u8>)>,
    /// Encrypted RX `0x17` records queued until we lock onto `server_application_traffic_secret_0`.
    pending_rx_app: Vec<([u8; 5], Vec<u8>)>,
    /// Index in `pending_rx_app` marking records received after client TX Application Data started.
    rx_post_tx_start: Option<usize>,
    tx_scan_attempts: u8,
    rx_scan_attempts: u8,
}

impl VmiTlsInspector {
    pub fn new(ctx: Arc<VmiTlsContext>) -> Self {
        Self {
            ctx,
            tx_framer: TlsRecordFramer::default(),
            rx_framer: TlsRecordFramer::default(),
            client_random: None,
            server_info: None,
            tx_key: None,
            rx_key: None,
            client_random_addrs: Vec::new(),
            tx_secret_addr: None,
            pending_tx_app: Vec::new(),
            pending_rx_app: Vec::new(),
            rx_post_tx_start: None,
            tx_scan_attempts: 0,
            rx_scan_attempts: 0,
        }
    }

    /// Observe outbound guest -> remote TCP bytes. Returns any newly decrypted Application Data chunks.
    pub fn observe_tx(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut decrypted = Vec::new();
        for (hdr, payload) in self.tx_framer.push(data) {
            match hdr[0] {
                0x16 if self.client_random.is_none()
                    && payload.len() >= 38
                    && payload[0] == 0x01 =>
                {
                    let mut rnd = [0u8; 32];
                    rnd.copy_from_slice(&payload[6..38]);
                    self.client_random = Some(rnd);
                }
                0x17 => {
                    if let Some(key) = &mut self.tx_key {
                        if let Some((ct, plain)) = key.decrypt_next(&hdr, &payload)
                            && ct == 0x17
                            && !plain.is_empty()
                        {
                            decrypted.push(plain);
                        }
                    } else if self.client_random.is_some()
                        && let Some(sinfo) = self.server_info
                        && self.pending_tx_app.len() < 8
                    {
                        self.pending_tx_app.push((hdr, payload));
                        // In TLS 1.3, the client's very first 0x17 record is `Client Finished`
                        // (36+1+16=53 B for SHA-256 or 52+1+16=69 B for SHA-384), encrypted with
                        // `client_handshake_traffic_secret` rather than `client_app_traffic_secret`.
                        // Wait until a real Application Data record arrives so we don't waste a scan.
                        let fin_len = CipherKind::from_suite(sinfo.cipher_suite)
                            .map(|c| 4 + c.hash_len() + 1 + 16)
                            .unwrap_or(53);
                        let only_finished = sinfo.is_tls13
                            && self.pending_tx_app.len() == 1
                            && self.pending_tx_app[0].1.len() == fin_len;
                        if !only_finished {
                            self.try_extract_tx_key(&mut decrypted);
                            if self.tx_key.is_some() && self.rx_post_tx_start.is_none() {
                                self.rx_post_tx_start = Some(self.pending_rx_app.len());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        decrypted
    }

    /// Observe inbound remote -> guest TCP bytes. Returns any newly decrypted Application Data chunks.
    pub fn observe_rx(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut decrypted = Vec::new();
        for (hdr, payload) in self.rx_framer.push(data) {
            match hdr[0] {
                0x16 if self.server_info.is_none() => {
                    if let Some(info) = parse_server_hello_handshake(&payload) {
                        self.server_info = Some(info);
                    }
                }
                0x17 => {
                    if let Some(key) = &mut self.rx_key {
                        if let Some((ct, plain)) = key.decrypt_next(&hdr, &payload)
                            && ct == 0x17
                            && !plain.is_empty()
                        {
                            decrypted.push(plain);
                        }
                    } else if self.client_random.is_some()
                        && self.server_info.is_some()
                        && self.pending_rx_app.len() < 16
                    {
                        self.pending_rx_app.push((hdr, payload));
                        // Wait until client TX Application Data has started so we don't burn RX
                        // scans on Server EncryptedExtensions / Certificate / Finished records.
                        if self.tx_key.is_some() {
                            self.try_extract_rx_key(&mut decrypted);
                        }
                    }
                }
                _ => {}
            }
        }
        decrypted
    }

    fn try_extract_tx_key(&mut self, out_plain: &mut Vec<Vec<u8>>) {
        if self.tx_key.is_some() || self.tx_scan_attempts >= 4 {
            return;
        }
        let (Some(client_random), Some(sinfo)) = (self.client_random, self.server_info) else {
            return;
        };
        let Some(cipher) = CipherKind::from_suite(sinfo.cipher_suite) else {
            return;
        };
        let ctx = self.ctx.clone();
        let Some(mut budget) = ctx.admit() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(750);
        self.tx_scan_attempts += 1;
        let hits = ctx.random_locations(&client_random, &mut budget, deadline);
        if !hits.is_empty() {
            self.client_random_addrs = hits.clone();
        }

        // Pass 1: Search around every `client_random` match for TLS 1.3 client_app_traffic_secret
        // or TLS 1.2 master_secret
        for &cr_addr in &hits {
            let base = cr_addr.saturating_sub(4096) & !3;
            let Some(mem) = ctx.read_slice(base, 20_480) else {
                continue;
            };
            let win_start = 0;
            let win_end = mem.len();
            if sinfo.is_tls13 {
                let sec_len = cipher.hash_len();
                if win_end < win_start + sec_len {
                    continue;
                }
                for pos in (win_start..=(win_end - sec_len)).step_by(4) {
                    if pos % 64 == 0 && Instant::now() >= deadline {
                        return;
                    }
                    let cand = &mem[pos..pos + sec_len];
                    if is_trivial_slice(cand) {
                        continue;
                    }
                    let tk = TrafficKey::from_tls13_secret(cipher, cand);
                    for (rec_idx, (hdr, payload)) in self.pending_tx_app.iter().enumerate() {
                        if let Some((ct, plain)) = tk.decrypt_record_at(hdr, payload, 0)
                            && ct == 0x17
                        {
                            self.ctx
                                .write_keylog("CLIENT_TRAFFIC_SECRET_0", &client_random, cand);
                            self.tx_secret_addr = Some(base + pos);
                            let mut active = tk;
                            active.seq = 1;
                            if !plain.is_empty() {
                                out_plain.push(plain);
                            }
                            for (h2, p2) in &self.pending_tx_app[rec_idx + 1..] {
                                if let Some((ct2, pl2)) = active.decrypt_next(h2, p2)
                                    && ct2 == 0x17
                                    && !pl2.is_empty()
                                {
                                    out_plain.push(pl2);
                                }
                            }
                            self.tx_key = Some(active);
                            self.pending_tx_app.clear();
                            return;
                        }
                    }
                }
            } else {
                // TLS 1.2: 48-byte master_secret derives BOTH client and server keys at once!
                if win_end < win_start + 48 {
                    continue;
                }
                for pos in (win_start..=(win_end - 48)).step_by(4) {
                    if pos % 64 == 0 && Instant::now() >= deadline {
                        return;
                    }
                    let cand = &mem[pos..pos + 48];
                    if is_trivial_slice(cand) {
                        continue;
                    }
                    let (c_tk, s_tk) = TrafficKey::from_tls12_master(
                        cipher,
                        cand,
                        &client_random,
                        &sinfo.server_random,
                    );
                    for (rec_idx, (hdr, payload)) in self.pending_tx_app.iter().enumerate() {
                        // In TLS 1.2, sequence 0 is Client Finished (0x16), so first AppData (0x17) is seq 1 (or 0 if renegotiated)
                        for try_seq in [1u64, 0u64, 2u64] {
                            if let Some((_, plain)) = c_tk.decrypt_record_at(hdr, payload, try_seq)
                            {
                                self.ctx.write_keylog("CLIENT_RANDOM", &client_random, cand);
                                self.tx_secret_addr = Some(base + pos);
                                let mut active_tx = c_tk;
                                active_tx.seq = try_seq + 1;
                                if !plain.is_empty() {
                                    out_plain.push(plain);
                                }
                                for (h2, p2) in &self.pending_tx_app[rec_idx + 1..] {
                                    if let Some((_, pl2)) = active_tx.decrypt_next(h2, p2)
                                        && !pl2.is_empty()
                                    {
                                        out_plain.push(pl2);
                                    }
                                }
                                self.tx_key = Some(active_tx);
                                let mut active_rx = s_tk;
                                active_rx.seq = 1; // seq 0 is Server Finished
                                self.rx_key = Some(active_rx);
                                self.pending_tx_app.clear();
                                return;
                            }
                        }
                    }
                }
            }
        }

        let base = (self.tx_scan_attempts as usize - 1) * (1 << 20);
        let Some(mem) = ctx.read_slice(base, (1 << 20) + 32_768) else {
            return;
        };
        // Pass 2: Fallback FindAES expanded round-key schedule scanner (for Go/rustls wiping client_random)
        if matches!(
            cipher,
            CipherKind::Aes128GcmSha256 | CipherKind::Aes256GcmSha384
        ) {
            let key_len = cipher.key_len();
            let schedules = scan_aes_key_schedules(&mem, key_len);
            let iv_len = if sinfo.is_tls13 { 12 } else { 4 };
            for (k_off, key_bytes) in schedules {
                let win_start = k_off.saturating_sub(1024) & !3;
                let win_end = (k_off + 1024).min(mem.len());
                if win_end < win_start + iv_len {
                    continue;
                }
                for iv_pos in (win_start..=(win_end - iv_len)).step_by(4) {
                    if iv_pos % 64 == 0 && Instant::now() >= deadline {
                        return;
                    }
                    let mut iv = [0u8; 12];
                    iv[..iv_len].copy_from_slice(&mem[iv_pos..iv_pos + iv_len]);
                    if is_trivial_slice(&iv[..iv_len]) {
                        continue;
                    }
                    let tk = TrafficKey {
                        cipher,
                        is_tls13: sinfo.is_tls13,
                        key_bytes: key_bytes.clone(),
                        iv,
                        seq: 0,
                    };
                    for (rec_idx, (hdr, payload)) in self.pending_tx_app.iter().enumerate() {
                        let seqs: &[u64] = if sinfo.is_tls13 { &[0] } else { &[1, 0] };
                        for &try_seq in seqs {
                            if let Some((ct, plain)) = tk.decrypt_record_at(hdr, payload, try_seq)
                                && ct == 0x17
                            {
                                self.tx_secret_addr = Some(base + k_off);
                                let mut active = tk;
                                active.seq = try_seq + 1;
                                if !plain.is_empty() {
                                    out_plain.push(plain);
                                }
                                for (h2, p2) in &self.pending_tx_app[rec_idx + 1..] {
                                    if let Some((ct2, pl2)) = active.decrypt_next(h2, p2)
                                        && ct2 == 0x17
                                        && !pl2.is_empty()
                                    {
                                        out_plain.push(pl2);
                                    }
                                }
                                self.tx_key = Some(active);
                                self.pending_tx_app.clear();
                                return;
                            }
                        }
                    }
                }
            }
        }
        // Use the remaining scan window and deadline for TLS 1.3 traffic secrets.
        // Recovers `client_application_traffic_secret_0` even when the runtime's allocator places
        // `traffic_secret` far from `client_random` (e.g. Go `crypto/tls` size-class `mspan`s,
        // `rustls`) — works for AES-128-GCM, AES-256-GCM, AND ChaCha20-Poly1305!
        if sinfo.is_tls13 {
            let fin_len = 4 + cipher.hash_len() + 1 + 16;
            let targets: Vec<RecordRef<'_>> = {
                let non_fin: Vec<_> = self
                    .pending_tx_app
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, p))| p.len() != fin_len)
                    .collect();
                if non_fin.is_empty() {
                    self.pending_tx_app.iter().enumerate().collect()
                } else {
                    non_fin
                }
            };
            if let Some((pos, rec_idx, seq_hit, secret, tk, plain)) =
                scan_high_entropy_tls13_secret(&mem, cipher, &targets, &[0], deadline)
            {
                self.ctx
                    .write_keylog("CLIENT_TRAFFIC_SECRET_0", &client_random, &secret);
                self.tx_secret_addr = Some(base + pos);
                let mut active = tk;
                active.seq = seq_hit + 1;
                if !plain.is_empty() {
                    out_plain.push(plain);
                }
                for (h2, p2) in &self.pending_tx_app[rec_idx + 1..] {
                    if let Some((ct2, pl2)) = active.decrypt_next(h2, p2)
                        && ct2 == 0x17
                        && !pl2.is_empty()
                    {
                        out_plain.push(pl2);
                    }
                }
                self.tx_key = Some(active);
                self.pending_tx_app.clear();
            }
        }
    }

    fn try_extract_rx_key(&mut self, out_plain: &mut Vec<Vec<u8>>) {
        if self.rx_key.is_some() || self.rx_scan_attempts >= 6 {
            return;
        }
        let (Some(client_random), Some(sinfo)) = (self.client_random, self.server_info) else {
            return;
        };
        if !sinfo.is_tls13 {
            return; // TLS 1.2 already derives rx_key from master_secret in try_extract_tx_key
        }
        let Some(cipher) = CipherKind::from_suite(sinfo.cipher_suite) else {
            return;
        };
        let ctx = self.ctx.clone();
        let Some(_budget) = ctx.admit() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(750);
        self.rx_scan_attempts += 1;

        let sec_len = cipher.hash_len();
        let rx_start = self
            .rx_post_tx_start
            .unwrap_or(0)
            .min(self.pending_rx_app.len());
        let rx_targets: Vec<RecordRef<'_>> = if rx_start < self.pending_rx_app.len() {
            self.pending_rx_app
                .iter()
                .enumerate()
                .skip(rx_start)
                .collect()
        } else {
            self.pending_rx_app.iter().enumerate().collect()
        };
        if rx_targets.is_empty() {
            return;
        }

        // Fast targeted scan right around tx_secret_addr (±16 KiB covers Go's 8 KiB mspan +
        // adjacent pages in <0.5 ms!) and client_random_addrs.
        let mut windows: Vec<(usize, Vec<u8>)> = Vec::new();
        if let Some(addr) = self.tx_secret_addr {
            let start = addr.saturating_sub(16_384) & !3;
            if let Some(slice) = self.ctx.read_slice(start, 32_768) {
                windows.push((start, slice));
            }
        }
        for &cr_addr in &self.client_random_addrs {
            let start = cr_addr.saturating_sub(4096) & !3;
            if let Some(slice) = self.ctx.read_slice(start, 20_480) {
                windows.push((start, slice));
            }
        }

        for (_base, buf) in &windows {
            if buf.len() < sec_len {
                continue;
            }
            for pos in (0..=(buf.len() - sec_len)).step_by(4) {
                if pos % 64 == 0 && Instant::now() >= deadline {
                    return;
                }
                let cand = &buf[pos..pos + sec_len];
                if is_trivial_slice(cand) {
                    continue;
                }
                let tk = TrafficKey::from_tls13_secret(cipher, cand);
                // Server TLS 1.3 handshake records precede application records; once application
                // traffic starts, the server may send 0..=3 NewSessionTicket (inner ct 0x16)
                // records using server_app_traffic_secret before HTTP AppData (inner ct 0x17).
                for &(rec_idx, (hdr, payload)) in &rx_targets {
                    for try_seq in 0u64..=4 {
                        if let Some((ct, plain)) = tk.decrypt_record_at(hdr, payload, try_seq)
                            && ct == 0x17
                        {
                            self.ctx
                                .write_keylog("SERVER_TRAFFIC_SECRET_0", &client_random, cand);
                            let mut active = tk;
                            active.seq = try_seq + 1;
                            if !plain.is_empty() {
                                out_plain.push(plain);
                            }
                            for (h2, p2) in &self.pending_rx_app[rec_idx + 1..] {
                                if let Some((ct2, pl2)) = active.decrypt_next(h2, p2)
                                    && ct2 == 0x17
                                    && !pl2.is_empty()
                                {
                                    out_plain.push(pl2);
                                }
                            }
                            self.rx_key = Some(active);
                            self.pending_rx_app.clear();
                            return;
                        }
                    }
                }
            }
        }

        // Pass 3 fallback for RX if server_app_traffic_secret landed on a distant Go/Rust heap page
        if self.rx_scan_attempts <= 2 {
            let base = self.tx_secret_addr.unwrap_or(0) & !((1 << 20) - 1);
            let Some(mem) = ctx.read_slice(base, (1 << 20) + 32_768) else {
                return;
            };
            if let Some((_pos, rec_idx, seq_hit, secret, tk, plain)) =
                scan_high_entropy_tls13_secret(
                    &mem,
                    cipher,
                    &rx_targets,
                    &[0, 1, 2, 3, 4],
                    deadline,
                )
            {
                self.ctx
                    .write_keylog("SERVER_TRAFFIC_SECRET_0", &client_random, &secret);
                let mut active = tk;
                active.seq = seq_hit + 1;
                if !plain.is_empty() {
                    out_plain.push(plain);
                }
                for (h2, p2) in &self.pending_rx_app[rec_idx + 1..] {
                    if let Some((ct2, pl2)) = active.decrypt_next(h2, p2)
                        && ct2 == 0x17
                        && !pl2.is_empty()
                    {
                        out_plain.push(pl2);
                    }
                }
                self.rx_key = Some(active);
                self.pending_rx_app.clear();
            }
        }
    }
}

fn is_trivial_slice(s: &[u8]) -> bool {
    let first = s[0];
    if s.iter().all(|&b| b == first) {
        return true;
    }
    let zeros = s.iter().filter(|&&b| b == 0).count();
    zeros > s.len() / 2
}

/// Fast high-entropy prefilter for 32-byte or 48-byte cryptographic HKDF secrets.
/// Eliminates >98% of Linux/Go/Rust guest RAM (zero pages, pointers, ASCII, structs) in ~10 ns
/// while passing >99.9999% of uniform random secrets.
#[inline]
fn is_high_entropy_secret(s: &[u8]) -> bool {
    if s.len() < 32 {
        return false;
    }
    let mut prev_w = 0u64;
    let mut ptr_like = 0u8;
    for (idx, chunk) in s.as_chunks::<8>().0.iter().enumerate() {
        let w = u64::from_le_bytes(*chunk);
        if w == 0 || w == u64::MAX || (idx > 0 && w == prev_w) {
            return false;
        }
        // User-space 64-bit pointers (0x0000_0040_xxxx_xxxx) or kernel pointers (0xffff_xxxx_...)
        let top16 = (w >> 48) as u16;
        if top16 == 0x0000 || top16 == 0xffff {
            ptr_like += 1;
        }
        prev_w = w;
    }
    if ptr_like >= 2 {
        return false;
    }
    let ascii = s
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b == b' ')
        .count();
    if ascii > (s.len() * 3) / 4 {
        return false;
    }
    let mut bits = [0u64; 4];
    for &b in &s[..32] {
        bits[(b >> 6) as usize] |= 1u64 << (b & 63);
    }
    let distinct =
        bits[0].count_ones() + bits[1].count_ones() + bits[2].count_ones() + bits[3].count_ones();
    distinct >= 22
}

type FramedRecord = ([u8; 5], Vec<u8>);
type RecordRef<'a> = (usize, &'a FramedRecord);
type SecretScanHit = (usize, usize, u64, Vec<u8>, TrafficKey, Vec<u8>);

/// Search a bounded memory window for TLS 1.3 `application_traffic_secret_0`.
/// Searches 32-byte aligned slots first (Go 32B `mspan`s), then +16 (Go 48B `mspan`s & 16B allocs),
/// then +8 (8B-aligned struct fields), stopping immediately across all worker threads on first match.
fn scan_high_entropy_tls13_secret(
    mem: &[u8],
    cipher: CipherKind,
    targets: &[RecordRef<'_>],
    seqs: &[u64],
    deadline: Instant,
) -> Option<SecretScanHit> {
    let sec_len = cipher.hash_len();
    if mem.len() < sec_len || targets.is_empty() {
        return None;
    }
    let n_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2);
    let max_pos = mem.len() - sec_len;
    let chunk_size = (max_pos / n_threads).max(4096) & !31;

    for &(phase_off, stride) in &[(0usize, 32usize), (16, 32), (8, 16)] {
        if Instant::now() >= deadline {
            break;
        }
        let found = AtomicBool::new(false);
        let hit: Mutex<Option<SecretScanHit>> = Mutex::new(None);

        std::thread::scope(|scope| {
            for t in 0..n_threads {
                let start = t * chunk_size;
                if start > max_pos {
                    break;
                }
                let end = if t + 1 == n_threads {
                    max_pos
                } else {
                    ((t + 1) * chunk_size).min(max_pos)
                };
                let found_ref = &found;
                let hit_ref = &hit;
                scope.spawn(move || {
                    let mut pos = start.div_ceil(stride) * stride + phase_off;
                    if pos < start {
                        pos += stride;
                    }
                    let mut iter_count = 0u32;
                    while pos <= end {
                        iter_count = iter_count.wrapping_add(1);
                        if iter_count % 8 == 1
                            && (found_ref.load(Ordering::Relaxed) || Instant::now() >= deadline)
                        {
                            return;
                        }
                        let cand = &mem[pos..pos + sec_len];
                        if is_high_entropy_secret(cand) {
                            let tk = TrafficKey::from_tls13_secret(cipher, cand);
                            for &(rec_idx, (hdr, payload)) in targets {
                                for &try_seq in seqs {
                                    if let Some((ct, plain)) =
                                        tk.decrypt_record_at(hdr, payload, try_seq)
                                        && ct == 0x17
                                    {
                                        found_ref.store(true, Ordering::Relaxed);
                                        let mut guard = hit_ref.lock().unwrap();
                                        if guard.is_none() {
                                            *guard = Some((
                                                pos,
                                                rec_idx,
                                                try_seq,
                                                cand.to_vec(),
                                                tk,
                                                plain,
                                            ));
                                        }
                                        return;
                                    }
                                }
                            }
                        }
                        pos += stride;
                    }
                });
            }
        });

        if let Some(res) = hit.into_inner().unwrap() {
            return Some(res);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Method 2: Opt-In Transparent Host TLS MITM Proxy (`--mitm-tls`)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct InsecureLabCertVerifier;

impl ServerCertVerifier for InsecureLabCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Ephemeral per-VM Root CA and leaf certificate cache for transparent host-side `--mitm-tls`.
#[derive(Default)]
struct LeafCache {
    configs: HashMap<String, (Instant, Arc<ServerConfig>)>,
    issued: VecDeque<Instant>,
}

pub struct MitmCa {
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaf_cache: Mutex<LeafCache>,
    upstream_client_config: Arc<ClientConfig>,
    crypto_provider: Arc<CryptoProvider>,
}

impl MitmCa {
    /// Generate a fresh ephemeral ECDSA P-256 Root CA for this VM session.
    pub fn generate(insecure_upstream: bool) -> Result<Arc<Self>> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format_err!("generate MITM CA key: {e}"))?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "unkernel-rs Forensic Lab CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "unkernel-rs");
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| format_err!("self-sign MITM CA cert: {e}"))?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = CertificateDer::from(ca_cert.der().to_vec());

        let mut client_cfg = if insecure_upstream {
            ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .map_err(|e| format_err!("rustls client builder: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureLabCertVerifier))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .map_err(|e| format_err!("rustls client builder: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Arc::new(Self {
            ca_cert_pem,
            ca_cert_der,
            ca_cert,
            ca_key,
            leaf_cache: Mutex::default(),
            upstream_client_config: Arc::new(client_cfg),
            crypto_provider: provider,
        }))
    }

    /// Root CA certificate in PEM format (installed into the disposable guest trust store).
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    #[cfg(test)]
    pub(crate) fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.ca_cert_der.clone()
    }

    pub fn server_config_for(&self, host_or_ip: &str) -> Result<Arc<ServerConfig>> {
        if host_or_ip.is_empty()
            || host_or_ip.len() > 253
            || ServerName::try_from(host_or_ip).is_err()
        {
            return Err(format_err!("invalid TLS server name"));
        }
        let name = host_or_ip.to_ascii_lowercase();
        let now = Instant::now();
        let mut cache = self.leaf_cache.lock().unwrap();
        cache
            .configs
            .retain(|_, (time, _)| now.duration_since(*time) < Duration::from_secs(3600));
        if let Some((_, config)) = cache.configs.get(&name) {
            return Ok(config.clone());
        }
        cache
            .issued
            .retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if cache.issued.len() >= 32 {
            return Err(format_err!("TLS certificate issuance rate exceeded"));
        }
        cache.issued.push_back(now);
        if cache.configs.len() >= 128
            && let Some(oldest) = cache
                .configs
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(n, _)| n.clone())
        {
            cache.configs.remove(&oldest);
        }

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format_err!("generate leaf key for {host_or_ip}: {e}"))?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, host_or_ip);
        if let Ok(ip) = host_or_ip.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = host_or_ip.try_into() {
            params.subject_alt_names.push(SanType::DnsName(dns));
        }
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format_err!("sign leaf cert for {host_or_ip}: {e}"))?;

        let chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            self.ca_cert_der.clone(),
        ];
        let key_der = PrivateKeyDer::try_from(leaf_key.serialize_der())
            .map_err(|e| format_err!("leaf key DER: {e}"))?;

        let mut srv_cfg = ServerConfig::builder_with_provider(self.crypto_provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| format_err!("rustls server builder: {e}"))?
            .with_no_client_auth()
            .with_single_cert(chain, key_der)
            .map_err(|e| format_err!("rustls leaf cert config: {e}"))?;
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        cache.configs.insert(name, (now, srv_cfg.clone()));
        Ok(srv_cfg)
    }

    /// Create a Sans-I/O duplex [`MitmSession`] for a new guest TLS connection.
    pub fn start_session(&self, sni_or_ip: &str) -> Result<MitmSession> {
        let srv_cfg = self.server_config_for(sni_or_ip)?;
        let server = ServerConnection::new(srv_cfg)
            .map_err(|e| format_err!("rustls ServerConnection: {e}"))?;
        let server_name = ServerName::try_from(sni_or_ip.to_string())
            .or_else(|_| ServerName::try_from("localhost".to_string()))
            .map_err(|e| format_err!("rustls ServerName: {e}"))?;
        let client = ClientConnection::new(self.upstream_client_config.clone(), server_name)
            .map_err(|e| format_err!("rustls ClientConnection: {e}"))?;
        Ok(MitmSession {
            server,
            client,
            pending_to_upstream: VecDeque::new(),
            pending_to_guest: VecDeque::new(),
            guest_eof_pending: false,
            upstream_eof_pending: false,
        })
    }
}

/// Output produced by feeding one side of a [`MitmSession`].
pub struct MitmStep {
    pub to_guest: Vec<u8>,
    pub to_upstream: Vec<u8>,
    pub decrypted: Vec<u8>,
}

const MAX_MITM_PENDING_BYTES: usize = 8 * 1024 * 1024;
const MITM_WRITE_CHUNK: usize = 16 * 1024;

fn drain_tls_reader<R: Read>(mut reader: R, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 8192];
    loop {
        match reader.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
}

/// Sans-I/O transparent TLS MITM bridge (`guest <-> ServerConnection <-> ClientConnection <-> upstream`).
pub struct MitmSession {
    server: ServerConnection,
    client: ClientConnection,
    pending_to_upstream: VecDeque<u8>,
    pending_to_guest: VecDeque<u8>,
    guest_eof_pending: bool,
    upstream_eof_pending: bool,
}

impl MitmSession {
    fn flush_server_out(&mut self, to_guest: &mut Vec<u8>) {
        while self.server.wants_write() {
            let _ = self.server.write_tls(to_guest);
        }
        if self.server.is_handshaking() {
            return;
        }
        while !self.pending_to_guest.is_empty() {
            let (head, _) = self.pending_to_guest.as_slices();
            let chunk_len = head.len().min(MITM_WRITE_CHUNK);
            let wrote = self
                .server
                .writer()
                .write(&head[..chunk_len])
                .unwrap_or_default();
            if wrote > 0 {
                self.pending_to_guest.drain(..wrote);
                while self.server.wants_write() {
                    let _ = self.server.write_tls(to_guest);
                }
            } else {
                while self.server.wants_write() {
                    let _ = self.server.write_tls(to_guest);
                }
                break;
            }
        }
        if self.upstream_eof_pending && self.pending_to_guest.is_empty() {
            self.upstream_eof_pending = false;
            self.server.send_close_notify();
            while self.server.wants_write() {
                let _ = self.server.write_tls(to_guest);
            }
        }
    }

    fn flush_client_out(&mut self, to_upstream: &mut Vec<u8>) {
        while self.client.wants_write() {
            let _ = self.client.write_tls(to_upstream);
        }
        if self.client.is_handshaking() {
            return;
        }
        while !self.pending_to_upstream.is_empty() {
            let (head, _) = self.pending_to_upstream.as_slices();
            let chunk_len = head.len().min(MITM_WRITE_CHUNK);
            let wrote = self
                .client
                .writer()
                .write(&head[..chunk_len])
                .unwrap_or_default();
            if wrote > 0 {
                self.pending_to_upstream.drain(..wrote);
                while self.client.wants_write() {
                    let _ = self.client.write_tls(to_upstream);
                }
            } else {
                while self.client.wants_write() {
                    let _ = self.client.write_tls(to_upstream);
                }
                break;
            }
        }
        if self.guest_eof_pending && self.pending_to_upstream.is_empty() {
            self.guest_eof_pending = false;
            self.client.send_close_notify();
            while self.client.wants_write() {
                let _ = self.client.write_tls(to_upstream);
            }
        }
    }

    /// Decrypt guest TLS records and produce any server-side TLS handshake/response bytes
    /// without yet forwarding the decrypted application payload upstream.
    pub fn receive_guest_tx(&mut self, data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut decrypted = Vec::new();
        let mut cursor = Cursor::new(data);
        while (cursor.position() as usize) < data.len() {
            let n = self
                .server
                .read_tls(&mut cursor)
                .map_err(|e| format_err!("mitm server read_tls: {e}"))?;
            self.server
                .process_new_packets()
                .map_err(|e| format_err!("mitm server process: {e}"))?;
            drain_tls_reader(self.server.reader(), &mut decrypted);
            if n == 0 {
                break;
            }
        }

        let mut to_guest = Vec::new();
        self.flush_server_out(&mut to_guest);
        Ok((decrypted, to_guest))
    }

    /// Queue validated guest plaintext for encryption and drain any ready upstream TLS records.
    pub fn queue_upstream_tx(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self
            .pending_to_upstream
            .len()
            .saturating_add(plaintext.len())
            > MAX_MITM_PENDING_BYTES
        {
            return Err(format_err!("mitm upstream pending buffer limit exceeded"));
        }
        self.pending_to_upstream.extend(plaintext);
        let mut to_upstream = Vec::new();
        self.flush_client_out(&mut to_upstream);
        Ok(to_upstream)
    }

    /// Feed encrypted bytes arriving from the guest VM.
    pub fn on_guest_tx(&mut self, data: &[u8]) -> Result<MitmStep> {
        let (decrypted, to_guest) = self.receive_guest_tx(data)?;
        let to_upstream = self.queue_upstream_tx(&decrypted)?;
        Ok(MitmStep {
            to_guest,
            to_upstream,
            decrypted,
        })
    }

    /// Feed encrypted bytes arriving from the remote upstream server.
    pub fn on_upstream_rx(&mut self, data: &[u8]) -> Result<MitmStep> {
        let mut decrypted = Vec::new();
        let mut cursor = Cursor::new(data);
        while (cursor.position() as usize) < data.len() {
            let n = self
                .client
                .read_tls(&mut cursor)
                .map_err(|e| format_err!("mitm client read_tls: {e}"))?;
            self.client
                .process_new_packets()
                .map_err(|e| format_err!("mitm client process: {e}"))?;
            drain_tls_reader(self.client.reader(), &mut decrypted);
            if n == 0 {
                break;
            }
        }

        if self.pending_to_guest.len().saturating_add(decrypted.len()) > MAX_MITM_PENDING_BYTES {
            return Err(format_err!("mitm guest pending buffer limit exceeded"));
        }
        self.pending_to_guest.extend(&decrypted);

        let mut to_upstream = Vec::new();
        self.flush_client_out(&mut to_upstream);
        let mut to_guest = Vec::new();
        self.flush_server_out(&mut to_guest);

        Ok(MitmStep {
            to_guest,
            to_upstream,
            decrypted,
        })
    }

    /// Flush TLS close_notify when the guest closes write half.
    pub fn on_guest_eof(&mut self) -> Vec<u8> {
        self.guest_eof_pending = true;
        let mut to_upstream = Vec::new();
        self.flush_client_out(&mut to_upstream);
        to_upstream
    }

    /// Flush TLS close_notify when upstream closes.
    pub fn on_upstream_eof(&mut self) -> Vec<u8> {
        self.upstream_eof_pending = true;
        let mut to_guest = Vec::new();
        self.flush_server_out(&mut to_guest);
        to_guest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_budget_reuses_existing_names_at_capacity() -> Result<()> {
        let ca = MitmCa::generate(false)?;
        let first = ca.server_config_for("one.example")?;
        ca.leaf_cache
            .lock()
            .unwrap()
            .issued
            .resize(32, Instant::now());
        assert!(Arc::ptr_eq(&first, &ca.server_config_for("ONE.EXAMPLE")?));
        assert!(ca.server_config_for("two.example").is_err());
        Ok(())
    }

    #[test]
    fn simultaneous_inspectors_share_one_scan_budget() -> Result<()> {
        let mut config = wasmtime::Config::new();
        config.wasm_threads(true).shared_memory(true);
        let engine = wasmtime::Engine::new(&config)?;
        let memory = SharedMemory::new(&engine, wasmtime::MemoryType::shared(1, 1))?;
        let ctx = VmiTlsContext::new(memory, 65536, None);
        let held = ctx.admit().unwrap();
        assert!(ctx.admit().is_none());
        drop(held);
        for _ in 1..6 {
            assert!(ctx.admit().is_some());
        }
        assert!(ctx.admit().is_none());
        Ok(())
    }

    use wasmtime::{Config, Engine, MemoryType};

    fn make_tls13_record(
        cipher: CipherKind,
        secret: &[u8],
        seq: u64,
        inner_ct: u8,
        pt: &[u8],
    ) -> Vec<u8> {
        let key_bytes = tls13_hkdf_expand_label(cipher, secret, b"key", cipher.key_len());
        let iv_vec = tls13_hkdf_expand_label(cipher, secret, b"iv", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec[..12]);
        let mut body = pt.to_vec();
        body.push(inner_ct);
        let total_len = (body.len() + 16) as u16;
        let hdr = [0x17, 0x03, 0x03, (total_len >> 8) as u8, total_len as u8];
        let unbound = UnboundKey::new(cipher.aead_alg(), &key_bytes).unwrap();
        let aead_key = LessSafeKey::new(unbound);
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(xor_iv_seq(&iv, seq)),
                Aad::from(&hdr[..]),
                &mut body,
            )
            .unwrap();
        let mut rec = Vec::with_capacity(5 + body.len());
        rec.extend_from_slice(&hdr);
        rec.extend_from_slice(&body);
        rec
    }

    #[test]
    fn vmi_tls13_recovers_client_and_server_secrets_from_shared_memory() {
        let mut wt_cfg = Config::new();
        wt_cfg.wasm_threads(true);
        wt_cfg.shared_memory(true);
        let engine = Engine::new(&wt_cfg).unwrap();
        let mem = SharedMemory::new(&engine, MemoryType::shared(2, 2)).unwrap();

        let client_random: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        let client_secret: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(3));
        let server_secret: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(9));

        // Simulate an OpenSSL SSL_CONNECTION struct in guest RAM holding client_random + traffic secrets
        let data = mem.data();
        let write_mem = |addr: usize, src: &[u8]| {
            for (i, &b) in src.iter().enumerate() {
                unsafe { AtomicU8::from_ptr(data[addr + i].get()).store(b, Ordering::Relaxed) };
            }
        };
        write_mem(0x4000, &client_random);
        write_mem(0x4120, &client_secret);
        write_mem(0x4160, &server_secret);

        let ctx = VmiTlsContext::new(mem, 2 * 65536, None);
        let mut insp = VmiTlsInspector::new(ctx);

        // Feed synthetic ClientHello + ServerHello (TLS 1.3 AES-128-GCM)
        let mut ch = vec![
            0x16, 0x03, 0x01, 0x00, 0x2a, 0x01, 0x00, 0x00, 0x26, 0x03, 0x03,
        ];
        ch.extend_from_slice(&client_random);
        ch.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        let ch_len = (ch.len() - 5) as u16;
        ch[3..5].copy_from_slice(&ch_len.to_be_bytes());
        assert!(insp.observe_tx(&ch).is_empty());

        let mut sh = vec![
            0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2c, 0x03, 0x03,
        ];
        sh.extend_from_slice(&[0xaa; 32]); // server_random
        sh.push(0); // sid_len
        sh.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        sh.push(0); // compression
        sh.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions=TLS1.3
        let sh_len = (sh.len() - 5) as u16;
        sh[3..5].copy_from_slice(&sh_len.to_be_bytes());
        assert!(insp.observe_rx(&sh).is_empty());

        // Feed encrypted client HTTP GET + encrypted server HTTP 200 OK
        let tx_rec = make_tls13_record(
            CipherKind::Aes128GcmSha256,
            &client_secret,
            0,
            0x17,
            b"GET /secret?tok=canary HTTP/1.1\r\nHost: exfil.test\r\n\r\n",
        );
        let tx_plain = insp.observe_tx(&tx_rec);
        assert_eq!(tx_plain.len(), 1);
        assert!(String::from_utf8_lossy(&tx_plain[0]).contains("GET /secret?tok=canary"));

        let rx_rec = make_tls13_record(
            CipherKind::Aes128GcmSha256,
            &server_secret,
            0,
            0x17,
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG",
        );
        let rx_plain = insp.observe_rx(&rx_rec);
        assert_eq!(rx_plain.len(), 1);
        assert!(String::from_utf8_lossy(&rx_plain[0]).contains("PONG"));
    }

    #[test]
    fn find_aes_detects_valid_aes128_schedule() {
        // FIPS-197 Appendix A.1 AES-128 test key
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut w = [0u32; 44];
        for i in 0..4 {
            w[i] = u32::from_be_bytes(key[4 * i..4 * (i + 1)].try_into().unwrap());
        }
        for i in 4..44 {
            let mut t = w[i - 1];
            if i % 4 == 0 {
                t = aes_sub_word(t.rotate_left(8)) ^ AES_RCON[(i / 4) - 1];
            }
            w[i] = w[i - 4] ^ t;
        }
        let mut mem = vec![0u8; 4096];
        for (i, word) in w.iter().enumerate() {
            mem[512 + i * 4..512 + (i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        let found = scan_aes_key_schedules(&mem, 16);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, 512);
        assert_eq!(found[0].1.as_slice(), &key);
    }

    #[test]
    fn mitm_ca_and_sans_io_handshake_decrypts_traffic() {
        let ca = MitmCa::generate(true).expect("generate MITM CA");
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));

        // Build a guest client trusting the ephemeral MITM CA
        let mut guest_roots = RootCertStore::empty();
        guest_roots.add(ca.ca_cert_der.clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let guest_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(guest_roots)
                .with_no_client_auth(),
        );
        let mut guest = ClientConnection::new(
            guest_cfg,
            ServerName::try_from("demo.lab.local".to_string()).unwrap(),
        )
        .unwrap();

        // Build an upstream TLS server with its own independent self-signed cert
        let up_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let up_cert = CertificateParams::new(vec!["demo.lab.local".to_string()])
            .unwrap()
            .self_signed(&up_key)
            .unwrap();
        let up_srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(up_cert.der().to_vec())],
                    PrivateKeyDer::try_from(up_key.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        let mut upstream = ServerConnection::new(up_srv_cfg).unwrap();

        let mut mitm = ca.start_session("demo.lab.local").unwrap();

        guest
            .writer()
            .write_all(b"POST /exfil HTTP/1.1\r\nHost: demo.lab.local\r\n\r\nSECRET=abc")
            .unwrap();

        let mut seen_tx = Vec::new();
        let mut seen_rx = Vec::new();
        let mut upstream_replied = false;

        for _ in 0..16 {
            let mut g2m = Vec::new();
            while guest.wants_write() {
                guest.write_tls(&mut g2m).unwrap();
            }
            if !g2m.is_empty() {
                let step = mitm.on_guest_tx(&g2m).unwrap();
                seen_tx.extend_from_slice(&step.decrypted);
                if !step.to_guest.is_empty() {
                    let mut c = Cursor::new(&step.to_guest);
                    while (c.position() as usize) < step.to_guest.len() {
                        guest.read_tls(&mut c).unwrap();
                        guest.process_new_packets().unwrap();
                    }
                }
                if !step.to_upstream.is_empty() {
                    let mut c = Cursor::new(&step.to_upstream);
                    while (c.position() as usize) < step.to_upstream.len() {
                        upstream.read_tls(&mut c).unwrap();
                        upstream.process_new_packets().unwrap();
                    }
                }
            }

            let mut up_plain = Vec::new();
            let mut tmp = [0u8; 1024];
            while let Ok(n) = upstream.reader().read(&mut tmp) {
                if n == 0 {
                    break;
                }
                up_plain.extend_from_slice(&tmp[..n]);
            }
            if !up_plain.is_empty() && !upstream_replied {
                upstream_replied = true;
                upstream
                    .writer()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    .unwrap();
            }

            let mut u2m = Vec::new();
            while upstream.wants_write() {
                upstream.write_tls(&mut u2m).unwrap();
            }
            if !u2m.is_empty() {
                let step = mitm.on_upstream_rx(&u2m).unwrap();
                seen_rx.extend_from_slice(&step.decrypted);
                if !step.to_upstream.is_empty() {
                    let mut c = Cursor::new(&step.to_upstream);
                    while (c.position() as usize) < step.to_upstream.len() {
                        upstream.read_tls(&mut c).unwrap();
                        upstream.process_new_packets().unwrap();
                    }
                }
                if !step.to_guest.is_empty() {
                    let mut c = Cursor::new(&step.to_guest);
                    while (c.position() as usize) < step.to_guest.len() {
                        guest.read_tls(&mut c).unwrap();
                        guest.process_new_packets().unwrap();
                    }
                }
            }
        }

        assert!(String::from_utf8_lossy(&seen_tx).contains("SECRET=abc"));
        assert!(String::from_utf8_lossy(&seen_rx).contains("HTTP/1.1 200 OK"));
    }

    #[test]
    fn mitm_session_preserves_large_guest_uploads_beyond_64kib() {
        let ca = MitmCa::generate(true).expect("generate MITM CA");
        let mut guest_roots = RootCertStore::empty();
        guest_roots.add(ca.ca_cert_der.clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let guest_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(guest_roots)
                .with_no_client_auth(),
        );
        let mut guest = ClientConnection::new(
            guest_cfg,
            ServerName::try_from("upload.lab.local".to_string()).unwrap(),
        )
        .unwrap();

        let up_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let up_cert = CertificateParams::new(vec!["upload.lab.local".to_string()])
            .unwrap()
            .self_signed(&up_key)
            .unwrap();
        let up_srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(up_cert.der().to_vec())],
                    PrivateKeyDer::try_from(up_key.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        let mut upstream = ServerConnection::new(up_srv_cfg).unwrap();
        let mut mitm = ca.start_session("upload.lab.local").unwrap();

        // First complete the guest-to-MITM handshake while delaying upstream handshake,
        // then upload >64 KiB (192 KiB) so plaintext queues across the handshake boundary.
        let payload: Vec<u8> = (0..(192 * 1024))
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let mut delayed_to_upstream = Vec::new();
        for _ in 0..4 {
            let mut g2m = Vec::new();
            while guest.wants_write() {
                guest.write_tls(&mut g2m).unwrap();
            }
            if !g2m.is_empty() {
                let step = mitm.on_guest_tx(&g2m).unwrap();
                delayed_to_upstream.extend_from_slice(&step.to_upstream);
                if !step.to_guest.is_empty() {
                    let mut c = Cursor::new(&step.to_guest);
                    while (c.position() as usize) < step.to_guest.len() {
                        guest.read_tls(&mut c).unwrap();
                        guest.process_new_packets().unwrap();
                    }
                }
            }
        }
        assert!(!guest.is_handshaking());

        // Stream the full 192 KiB upload from guest into MITM before upstream even replies.
        let mut offset = 0;
        while offset < payload.len() {
            let end = (offset + 16_384).min(payload.len());
            guest.writer().write_all(&payload[offset..end]).unwrap();
            offset = end;
            let mut g2m = Vec::new();
            while guest.wants_write() {
                guest.write_tls(&mut g2m).unwrap();
            }
            let step = mitm.on_guest_tx(&g2m).unwrap();
            delayed_to_upstream.extend_from_slice(&step.to_upstream);
        }

        // Now deliver the upstream handshake and verify every single uploaded byte arrives intact.
        let mut received_upstream = Vec::new();
        if !delayed_to_upstream.is_empty() {
            let mut c = Cursor::new(&delayed_to_upstream);
            while (c.position() as usize) < delayed_to_upstream.len() {
                upstream.read_tls(&mut c).unwrap();
                upstream.process_new_packets().unwrap();
                drain_tls_reader(upstream.reader(), &mut received_upstream);
            }
        }
        for _ in 0..16 {
            let mut u2m = Vec::new();
            while upstream.wants_write() {
                upstream.write_tls(&mut u2m).unwrap();
            }
            if !u2m.is_empty() {
                let step = mitm.on_upstream_rx(&u2m).unwrap();
                if !step.to_upstream.is_empty() {
                    let mut c = Cursor::new(&step.to_upstream);
                    while (c.position() as usize) < step.to_upstream.len() {
                        upstream.read_tls(&mut c).unwrap();
                        upstream.process_new_packets().unwrap();
                        drain_tls_reader(upstream.reader(), &mut received_upstream);
                    }
                }
                if !step.to_guest.is_empty() {
                    let mut c = Cursor::new(&step.to_guest);
                    while (c.position() as usize) < step.to_guest.len() {
                        guest.read_tls(&mut c).unwrap();
                        guest.process_new_packets().unwrap();
                    }
                }
            }
            if received_upstream.len() == payload.len() {
                break;
            }
        }
        assert_eq!(received_upstream.len(), payload.len());
        assert_eq!(received_upstream, payload);
    }

    #[test]
    fn vmi_tls13_pass3_recovers_split_heap_secrets_without_client_random_for_chacha20() {
        let mut wt_cfg = Config::new();
        wt_cfg.wasm_threads(true);
        wt_cfg.shared_memory(true);
        let engine = Engine::new(&wt_cfg).unwrap();
        let mem = SharedMemory::new(&engine, MemoryType::shared(4, 4)).unwrap();

        let client_random: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        // High-entropy secrets placed on separate Go-style 32-byte aligned pages, with NO client_random in RAM!
        let client_secret: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0x83));
        let server_secret: [u8; 32] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(0x41));

        let data = mem.data();
        let write_mem = |addr: usize, src: &[u8]| {
            for (i, &b) in src.iter().enumerate() {
                unsafe { AtomicU8::from_ptr(data[addr + i].get()).store(b, Ordering::Relaxed) };
            }
        };
        write_mem(0x1_2040, &client_secret); // 32B-aligned
        write_mem(0x3_4080, &server_secret); // distant 32B-aligned page (>128 KiB away!)

        let ctx = VmiTlsContext::new(mem, 4 * 65536, None);
        let mut insp = VmiTlsInspector::new(ctx);

        let mut ch = vec![
            0x16, 0x03, 0x01, 0x00, 0x2a, 0x01, 0x00, 0x00, 0x26, 0x03, 0x03,
        ];
        ch.extend_from_slice(&client_random);
        ch.extend_from_slice(&[0, 0, 2, 0x13, 0x03, 1, 0]);
        let ch_len = (ch.len() - 5) as u16;
        ch[3..5].copy_from_slice(&ch_len.to_be_bytes());
        insp.observe_tx(&ch);

        let mut sh = vec![
            0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2c, 0x03, 0x03,
        ];
        sh.extend_from_slice(&[0xbb; 32]);
        sh.push(0);
        sh.extend_from_slice(&0x1303u16.to_be_bytes()); // TLS_CHACHA20_POLY1305_SHA256
        sh.push(0);
        sh.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let sh_len = (sh.len() - 5) as u16;
        sh[3..5].copy_from_slice(&sh_len.to_be_bytes());
        insp.observe_rx(&sh);

        let tx_rec = make_tls13_record(
            CipherKind::ChaCha20Poly1305Sha256,
            &client_secret,
            0,
            0x17,
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        );
        let tx_plain = insp.observe_tx(&tx_rec);
        assert_eq!(tx_plain.len(), 1);
        assert_eq!(tx_plain[0], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        let rx_rec = make_tls13_record(
            CipherKind::ChaCha20Poly1305Sha256,
            &server_secret,
            1, // simulate 1 NewSessionTicket before AppData
            0x17,
            b"GO_CHACHA20_RX_OK",
        );
        let rx_plain = insp.observe_rx(&rx_rec);
        assert_eq!(rx_plain.len(), 1);
        assert_eq!(rx_plain[0], b"GO_CHACHA20_RX_OK");
    }
}

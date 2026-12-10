//! Native Rust parser for `unkernel.wasm` bundle custom sections and `KWP1` kernel patches
//! (`unkernel.kernel.smp.kwpatch`), eliminating any Node.js build/unpack dependency.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use wasmtime::{Result, bail, format_err};

const MAX_MODULE_BYTES: usize = 128 << 20;
const MAX_RECORDS: usize = 1 << 20;

fn end_at(start: usize, len: usize, end: usize) -> Result<usize> {
    start
        .checked_add(len)
        .filter(|&n| n <= end)
        .ok_or_else(|| format_err!("truncated kernel record"))
}

const BUNDLE_PREFIX: &str = "unkernel.";

/// Parsed metadata and unpacked SMP Wasm module extracted from an `unkernel.wasm` bundle.
#[derive(Debug, Clone)]
pub struct UnpackedBundle {
    pub smp_wasm: Vec<u8>,
    pub initrd: Vec<u8>,
    pub cmdline: String,
    pub datadisk: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct Section {
    id: u8,
    start: usize,
    payload: usize,
    end: usize,
}

fn parse_sections(wasm: &[u8]) -> Result<Vec<Section>> {
    if wasm.len() > 256 << 20 || wasm.len() < 8 || &wasm[0..4] != b"\0asm" {
        bail!("invalid wasm header");
    }
    let mut p = 8usize;
    let mut out = Vec::new();
    while p < wasm.len() {
        let start = p;
        let id = wasm[p];
        p += 1;
        let size = read_uleb_slice(wasm, &mut p)?;
        let end = p
            .checked_add(size)
            .ok_or_else(|| format_err!("section size overflow"))?;
        if end > wasm.len() {
            bail!("truncated wasm section {id}");
        }
        if out.len() >= 65536 {
            bail!("too many Wasm sections");
        }
        out.push(Section {
            id,
            start,
            payload: p,
            end,
        });
        p = end;
    }
    Ok(out)
}

fn read_uleb_slice(buf: &[u8], p: &mut usize) -> Result<usize> {
    Ok(usize::try_from(read_uleb_u64(buf, p)?)?)
}

fn read_uleb_u64(buf: &[u8], p: &mut usize) -> Result<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        if *p >= buf.len() {
            bail!("truncated uleb128");
        }
        let b = buf[*p];
        *p += 1;
        if shift == 63 && b > 1 {
            bail!("uleb128 overflow");
        }
        v |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            bail!("uleb128 overflow");
        }
    }
    Ok(v)
}

fn read_sleb_i128(buf: &[u8], p: &mut usize) -> Result<i128> {
    let mut v = 0i128;
    let mut shift = 0u32;
    loop {
        if *p >= buf.len() {
            bail!("truncated sleb128");
        }
        let b = buf[*p];
        *p += 1;
        v |= ((b & 0x7f) as i128) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if (b & 0x40) != 0 && shift < 128 {
                v |= !0i128 << shift;
            }
            break;
        }
        if shift >= 120 {
            bail!("sleb128 overflow");
        }
    }
    Ok(v)
}

fn write_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn write_sleb(out: &mut Vec<u8>, mut v: i128) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if done {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn parse_custom_name(wasm: &[u8], payload: usize, end: usize) -> Result<(&str, usize)> {
    let mut p = payload;
    let len = read_uleb_slice(wasm, &mut p)?;
    if len > end.saturating_sub(p) || p > end {
        bail!("kernel bundle: bad custom section name");
    }
    let name = std::str::from_utf8(&wasm[p..p + len])
        .map_err(|_| format_err!("kernel bundle: invalid utf-8 custom section name"))?;
    Ok((name, p + len))
}

/// Extract all custom sections from a Wasm module.
pub fn parse_custom_sections(wasm: &[u8]) -> Result<HashMap<String, Vec<u8>>> {
    let mut out = HashMap::new();
    for s in parse_sections(wasm)? {
        if s.id == 0
            && let Ok((name, data)) = parse_custom_name(wasm, s.payload, s.end)
        {
            out.insert(name.to_string(), wasm[data..s.end].to_vec());
        }
    }
    Ok(out)
}

struct Reader<'a> {
    u8: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(u8: &'a [u8]) -> Self {
        Self { u8, p: 0 }
    }

    fn uleb(&mut self) -> Result<u64> {
        read_uleb_u64(self.u8, &mut self.p)
    }

    fn zig(&mut self) -> Result<i64> {
        let v = self.uleb()?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }

    fn length(&mut self) -> Result<usize> {
        Ok(usize::try_from(self.uleb()?)?)
    }

    fn count(&mut self, width: usize) -> Result<usize> {
        let n = self.length()?;
        if n > MAX_RECORDS || n > (self.u8.len() - self.p) / width {
            bail!("invalid kernel record count");
        }
        Ok(n)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.u8.len() - self.p {
            bail!("kernel patch: truncated");
        }
        let s = &self.u8[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
}

struct Remap {
    funcs: Vec<i32>,
    globals: Vec<i32>,
    types: Vec<i32>,
    data: Vec<(i64, i64, i64)>, // (start, end, delta)
}

fn decode_remap(r: &mut Reader<'_>) -> Result<Remap> {
    let mut read_map = || -> Result<Vec<i32>> {
        let n = r.count(1)?;
        let mut m = Vec::new();
        m.try_reserve_exact(n)?;
        let mut prev: i64 = -1;
        for _ in 0..n {
            let delta = r.zig()?;
            prev = (prev + 1)
                .checked_add(delta)
                .ok_or_else(|| format_err!("remap index overflow"))?;
            m.push(i32::try_from(prev)?);
        }
        Ok(m)
    };
    let funcs = read_map()?;
    let globals = read_map()?;
    let types = read_map()?;
    let nd = r.count(3)?;
    let mut data = Vec::new();
    data.try_reserve_exact(nd)?;
    let mut at: i64 = 0;
    for _ in 0..nd {
        at = at
            .checked_add(i64::try_from(r.uleb()?)?)
            .ok_or_else(|| format_err!("remap range overflow"))?;
        let start = at;
        at = at
            .checked_add(i64::try_from(r.uleb()?)?)
            .ok_or_else(|| format_err!("remap range overflow"))?;
        let end = at;
        let delta = r.zig()?;
        if start.checked_add(delta).is_none() || end.checked_add(delta).is_none() {
            bail!("remap delta overflow");
        }
        data.push((start, end, delta));
    }
    Ok(Remap {
        funcs,
        globals,
        types,
        data,
    })
}

fn map_data(data: &[(i64, i64, i64)], v: i64) -> i64 {
    let mut lo: isize = 0;
    let mut hi: isize = data.len() as isize - 1;
    while lo <= hi {
        let mid = ((lo + hi) >> 1) as usize;
        let (start, end, delta) = data[mid];
        if v < start {
            hi = mid as isize - 1;
        } else if v >= end {
            lo = mid as isize + 1;
        } else {
            return v + delta;
        }
    }
    v
}

#[derive(Clone, Copy)]
enum ImmKind {
    Func,
    Global,
    Type,
    BlockType,
    Offset,
    Const32,
    Const64,
}

fn walk_body<F>(w: &[u8], mut p: usize, end: usize, mut imm: F) -> Result<()>
where
    F: FnMut(ImmKind, i128, usize, usize),
{
    let w = &w[..end];
    let nl = read_uleb_slice(w, &mut p)?;
    for _ in 0..nl {
        let _ = read_uleb_slice(w, &mut p)?;
        p += 1;
    }
    while p < end {
        let op = w[p];
        p += 1;
        if op <= 1
            || op == 5
            || op == 11
            || op == 15
            || op == 26
            || op == 27
            || (69..=196).contains(&op)
            || op == 209
        {
            continue;
        }
        match op {
            2..=4 => {
                let b = *w
                    .get(p)
                    .ok_or_else(|| format_err!("truncated block type"))?;
                if b == 64 || (111..=127).contains(&b) {
                    p += 1;
                } else {
                    let s = p;
                    let v = read_sleb_i128(w, &mut p)?;
                    imm(ImmKind::BlockType, v, s, p);
                }
            }
            12 | 13 | 32 | 33 | 34 | 37 | 38 => {
                let _ = read_uleb_u64(w, &mut p)?;
            }
            14 => {
                let n = read_uleb_slice(w, &mut p)?;
                for _ in 0..=n {
                    let _ = read_uleb_u64(w, &mut p)?;
                }
            }
            16 | 18 | 210 => {
                let s = p;
                let v = read_uleb_u64(w, &mut p)? as i128;
                imm(ImmKind::Func, v, s, p);
            }
            17 | 19 => {
                let s = p;
                let v = read_uleb_u64(w, &mut p)? as i128;
                imm(ImmKind::Type, v, s, p);
                let _ = read_uleb_u64(w, &mut p)?;
            }
            28 => {
                let n = read_uleb_slice(w, &mut p)?;
                p = end_at(p, n, end)?;
            }
            35 | 36 => {
                let s = p;
                let v = read_uleb_u64(w, &mut p)? as i128;
                imm(ImmKind::Global, v, s, p);
            }
            63 | 64 => {
                let _ = read_uleb_u64(w, &mut p)?;
            }
            65 => {
                let s = p;
                let v = read_sleb_i128(w, &mut p)?;
                imm(ImmKind::Const32, v, s, p);
            }
            66 => {
                let s = p;
                let v = read_sleb_i128(w, &mut p)?;
                imm(ImmKind::Const64, v, s, p);
            }
            67 => p += 4,
            68 => p += 8,
            208 => p += 1,
            252 => {
                let sub = read_uleb_u64(w, &mut p)?;
                if sub <= 7 {
                    // no immediates
                } else if matches!(sub, 9 | 11 | 13 | 15 | 16 | 17) {
                    let _ = read_uleb_u64(w, &mut p)?;
                } else if matches!(sub, 8 | 10 | 12 | 14) {
                    let _ = read_uleb_u64(w, &mut p)?;
                    let _ = read_uleb_u64(w, &mut p)?;
                } else {
                    bail!("kremap: unknown opcode 0xfc {sub}");
                }
            }
            254 => {
                if read_uleb_u64(w, &mut p)? == 3 {
                    p += 1;
                } else {
                    if (read_uleb_u64(w, &mut p)? & 64) != 0 {
                        let _ = read_uleb_u64(w, &mut p)?;
                    }
                    let s = p;
                    let v = read_uleb_u64(w, &mut p)? as i128;
                    imm(ImmKind::Offset, v, s, p);
                }
            }
            40..=62 => {
                if (read_uleb_u64(w, &mut p)? & 64) != 0 {
                    let _ = read_uleb_u64(w, &mut p)?;
                }
                let s = p;
                let v = read_uleb_u64(w, &mut p)? as i128;
                imm(ImmKind::Offset, v, s, p);
            }
            _ => bail!("kremap: unknown opcode 0x{op:02x} at {}", p - 1),
        }
    }
    if p != end {
        bail!("truncated function body");
    }
    Ok(())
}

fn apply_remap(base: &[u8], m: &Remap) -> Result<Vec<u8>> {
    let sections = parse_sections(base)?;
    let Some(code) = sections.into_iter().find(|s| s.id == 10) else {
        return Ok(base.to_vec());
    };
    let mut p = code.payload;
    let n = read_uleb_slice(base, &mut p)?;
    let mut body = Vec::with_capacity((code.end - code.payload) + 65536);
    write_uleb(&mut body, n as u64);
    let mut fn_buf = Vec::with_capacity(65536);
    let has_data = !m.data.is_empty();
    let map_idx = |t: &[i32], v: i128| -> i128 {
        if v >= 0 && (v as usize) < t.len() {
            t[v as usize] as i128
        } else {
            v
        }
    };

    for _ in 0..n {
        let size = read_uleb_slice(base, &mut p)?;
        let start = p;
        if size > 4 << 20 {
            bail!("function exceeds remap limit");
        }
        let end = end_at(p, size, code.end)?;
        fn_buf.clear();
        let mut last = start;

        walk_body(base, start, end, |kind, v, s, e| {
            let nv = match kind {
                ImmKind::Func => map_idx(&m.funcs, v),
                ImmKind::Global => map_idx(&m.globals, v),
                ImmKind::Type | ImmKind::BlockType => map_idx(&m.types, v),
                ImmKind::Offset => {
                    if !has_data {
                        return;
                    }
                    map_data(&m.data, v as i64) as i128
                }
                ImmKind::Const32 | ImmKind::Const64 => {
                    if !has_data || v <= 0 || v > u32::MAX as i128 {
                        return;
                    }
                    map_data(&m.data, v as i64) as i128
                }
            };
            if nv == v {
                return;
            }
            fn_buf.extend_from_slice(&base[last..s]);
            match kind {
                ImmKind::Const32 | ImmKind::Const64 | ImmKind::BlockType => {
                    write_sleb(&mut fn_buf, nv);
                }
                _ => write_uleb(&mut fn_buf, nv as u64),
            }
            last = e;
        })?;

        fn_buf.extend_from_slice(&base[last..end]);
        write_uleb(&mut body, fn_buf.len() as u64);
        end_at(body.len(), fn_buf.len(), MAX_MODULE_BYTES)?;
        body.extend_from_slice(&fn_buf);
        p = end;
    }

    let mut out =
        Vec::with_capacity(base.len() + body.len().saturating_sub(code.end - code.payload) + 16);
    out.extend_from_slice(&base[0..code.start]);
    out.push(10);
    write_uleb(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out.extend_from_slice(&base[code.end..]);
    Ok(out)
}

fn apply_kernel_patch(base: &[u8], patch: &[u8], verify: bool) -> Result<Vec<u8>> {
    let mut r = Reader::new(patch);
    let magic = r.take(4)?;
    if magic != b"KWP1" {
        bail!("kernel patch: not a KWP1 patch");
    }
    let remap_flag = (r.uleb()? & 1) != 0;
    let base_len = r.length()?;
    let target_len = r.length()?;
    if target_len > MAX_MODULE_BYTES || base_len > MAX_MODULE_BYTES {
        bail!("kernel module exceeds size limit");
    }
    let base_sha256 = r.take(32)?;
    let target_sha256 = r.take(32)?;

    if base.len() != base_len {
        bail!(
            "kernel patch: base length {} != expected {}",
            base.len(),
            base_len
        );
    }
    if verify {
        let got = Sha256::digest(base);
        if got.as_slice() != base_sha256 {
            bail!("kernel patch: base SHA-256 mismatch");
        }
    }

    let remapped;
    let src: &[u8] = if remap_flag {
        let remap = decode_remap(&mut r)?;
        remapped = apply_remap(base, &remap)?;
        &remapped
    } else {
        base
    };

    let n = r.count(3)?;
    let mut ctrl = Vec::new();
    ctrl.try_reserve_exact(n)?;
    let mut produced = 0;
    let mut add_total = 0usize;
    for _ in 0..n {
        let add = r.length()?;
        let copy = r.length()?;
        let seek = r.zig()?;
        add_total = add_total
            .checked_add(add)
            .ok_or_else(|| format_err!("add_total overflow"))?;
        produced = end_at(end_at(produced, add, target_len)?, copy, target_len)?;
        ctrl.push((add, copy, seek));
    }

    if produced != target_len {
        bail!("kernel control lengths do not match target");
    }
    let mut diff = Vec::new();
    diff.try_reserve_exact(add_total)?;
    diff.resize(add_total, 0u8);
    let mut i = 0usize;
    while i < add_total {
        let previous = i;
        i = end_at(i, r.length()?, add_total)?;
        let lit = r.length()?;
        if lit > add_total - i || (previous == i && lit == 0) {
            bail!("kernel patch: corrupt difference bytes");
        }
        diff[i..i + lit].copy_from_slice(r.take(lit)?);
        i += lit;
    }

    let extra = &r.u8[r.p..];
    if extra.len() != target_len - add_total {
        bail!("invalid kernel literal length");
    }
    let mut out = Vec::new();
    out.try_reserve_exact(target_len)?;
    out.resize(target_len, 0u8);
    let mut o = 0usize;
    let mut op: isize = 0;
    let mut dp = 0usize;
    let mut ep = 0usize;

    for (add, copy, seek) in ctrl {
        if o + add + copy > out.len()
            || op < 0
            || (op as usize) > src.len()
            || add > src.len() - (op as usize)
            || ep + copy > extra.len()
        {
            bail!("kernel patch: corrupt control tuple");
        }
        let opu = op as usize;
        for k in 0..add {
            out[o + k] = src[opu + k].wrapping_add(diff[dp + k]);
        }
        o += add;
        op += add as isize;
        dp += add;
        out[o..o + copy].copy_from_slice(&extra[ep..ep + copy]);
        o += copy;
        ep += copy;
        op = op
            .checked_add(isize::try_from(seek)?)
            .ok_or_else(|| format_err!("kernel patch seek overflow"))?;
    }

    if o != out.len() {
        bail!("kernel patch: short output ({o} != {})", out.len());
    }
    if verify {
        let got = Sha256::digest(&out);
        if got.as_slice() != target_sha256 {
            bail!("kernel patch: output SHA-256 mismatch");
        }
    }
    Ok(out)
}

/// Unpack the SMP Wasm kernel (`unkernel.kernel.smp.kwpatch`), initrd, and cmdline directly
/// from an unmodified `unkernel.wasm` bundle.
pub fn unpack_smp_bundle(bundle: &[u8]) -> Result<UnpackedBundle> {
    let parts = BundleParts::parse(bundle)?;
    Ok(UnpackedBundle {
        smp_wasm: parts.smp_kernel()?,
        initrd: parts.initrd.to_vec(),
        cmdline: parts.cmdline.to_owned(),
        datadisk: parts.datadisk.to_vec(),
    })
}

/// Boot payloads can be read directly from the verified bundle on an AOT cache hit.
pub(crate) struct BundleParts<'a> {
    core: Vec<&'a [u8]>,
    extra: Vec<&'a [u8]>,
    smp_patch: Option<&'a [u8]>,
    pub initrd: &'a [u8],
    pub cmdline: &'a str,
    pub datadisk: &'a [u8],
}

impl<'a> BundleParts<'a> {
    pub fn parse(bundle: &'a [u8]) -> Result<Self> {
        let sections = parse_sections(bundle)?;
        let mut parts = Self {
            core: vec![&bundle[..8]],
            extra: Vec::new(),
            smp_patch: None,
            initrd: &[],
            cmdline: "console=hvc0 rdinit=/init",
            datadisk: &[],
        };
        for s in sections {
            let section = &bundle[s.start..s.end];
            if s.id == 0 {
                let (name, data) = parse_custom_name(bundle, s.payload, s.end)?;
                let contents = &bundle[data..s.end];
                match name {
                    "unkernel.kernel.smp.kwpatch" => {
                        parts.smp_patch = Some(contents);
                        continue;
                    }
                    "unkernel.initrd" => parts.initrd = contents,
                    "unkernel.datadisk" => parts.datadisk = contents,
                    "unkernel.cmdline" => {
                        if let Ok(text) = std::str::from_utf8(contents) {
                            parts.cmdline = text;
                        }
                    }
                    _ => {}
                }
                if name.starts_with(BUNDLE_PREFIX) {
                    parts.extra.push(section);
                    continue;
                }
            }
            parts.core.push(section);
        }
        Ok(parts)
    }

    pub fn smp_kernel(&self) -> Result<Vec<u8>> {
        let base = self.core.concat();
        let mut smp = match self.smp_patch {
            Some(patch) => apply_kernel_patch(&base, patch, true)?,
            None => base,
        };
        for section in &self.extra {
            smp.extend_from_slice(section);
        }
        Ok(smp)
    }
}

/// Ensure every mutable global in a Wasm module is exported so the multi-instance
/// task scheduler can save and restore per-CPU Wasm globals across `wasm_switch_to`
/// even when upstream builds strip `--export-all` (unkernel `v0.3.0+`).
pub fn ensure_mutable_globals_exported(wasm: &[u8]) -> Result<Vec<u8>> {
    let sections = parse_sections(wasm)?;
    let mut imported_globals: u32 = 0;
    let mut mut_globals: Vec<u32> = Vec::new();

    for s in &sections {
        if s.id == 2 {
            // Import section: count imported globals (kind == 0x03) so defined
            // global indices match the Wasm global index space.
            let mut p = s.payload;
            let count = read_uleb_slice(wasm, &mut p)?;
            if count > MAX_RECORDS {
                bail!("too many Wasm entries");
            }
            for _ in 0..count {
                let mlen = read_uleb_slice(wasm, &mut p)?;
                p = end_at(p, mlen, s.end)?;
                let flen = read_uleb_slice(wasm, &mut p)?;
                p = end_at(p, flen, s.end)?;
                if p >= s.end {
                    bail!("truncated import entry");
                }
                let kind = wasm[p];
                p += 1;
                match kind {
                    0x00 => {
                        let _ = read_uleb_u64(wasm, &mut p)?;
                    }
                    0x01 => {
                        p += 1; // reftype
                        let flags = *wasm
                            .get(p)
                            .filter(|_| p < s.end)
                            .ok_or_else(|| format_err!("truncated import flags"))?;
                        p += 1;
                        let _ = read_uleb_u64(wasm, &mut p)?;
                        if (flags & 0x01) != 0 {
                            let _ = read_uleb_u64(wasm, &mut p)?;
                        }
                    }
                    0x02 => {
                        let flags = *wasm
                            .get(p)
                            .filter(|_| p < s.end)
                            .ok_or_else(|| format_err!("truncated import flags"))?;
                        p += 1;
                        let _ = read_uleb_u64(wasm, &mut p)?;
                        if (flags & 0x01) != 0 {
                            let _ = read_uleb_u64(wasm, &mut p)?;
                        }
                    }
                    0x03 => {
                        p += 1; // valtype
                        let mutability = *wasm
                            .get(p)
                            .filter(|_| p < s.end)
                            .ok_or_else(|| format_err!("truncated import mutability"))?;
                        p += 1;
                        if mutability == 1 {
                            mut_globals.push(imported_globals);
                        }
                        imported_globals += 1;
                    }
                    0x04 => {
                        p += 1; // attribute
                        let _ = read_uleb_u64(wasm, &mut p)?;
                    }
                    other => bail!("unsupported import kind 0x{other:02x}"),
                }
            }
        } else if s.id == 6 {
            // Global section
            let mut p = s.payload;
            let count = read_uleb_slice(wasm, &mut p)?;
            if count > MAX_RECORDS {
                bail!("too many Wasm entries");
            }
            for i in 0..count {
                if p + 2 > s.end {
                    bail!("truncated global entry");
                }
                let _valtype = wasm[p];
                let mutability = wasm[p + 1];
                p += 2;
                // Skip constant init expression until 0x0b (end).
                loop {
                    if p >= s.end {
                        bail!("unterminated global init expression");
                    }
                    let op = wasm[p];
                    p += 1;
                    match op {
                        0x0b => break,
                        0x41 | 0x42 | 0xd0 => {
                            let _ = read_sleb_i128(wasm, &mut p)?;
                        }
                        0x43 => p += 4,
                        0x44 => p += 8,
                        0x23 | 0xd2 => {
                            let _ = read_uleb_u64(wasm, &mut p)?;
                        }
                        0x6a..=0x6c | 0x7c..=0x7e => {}
                        other => bail!("unsupported global init opcode 0x{other:02x}"),
                    }
                }
                if mutability == 1 {
                    mut_globals.push(imported_globals + i as u32);
                }
            }
        }
    }

    if mut_globals.is_empty() {
        return Ok(wasm.to_vec());
    }

    // Check which mutable globals are already exported in section 7.
    let mut exported_globals = std::collections::HashSet::new();
    let export_sec = sections.iter().find(|s| s.id == 7).copied();
    if let Some(es) = export_sec {
        let mut p = es.payload;
        let count = read_uleb_slice(wasm, &mut p)?;
        if count > MAX_RECORDS {
            bail!("too many Wasm entries");
        }
        for _ in 0..count {
            let nlen = read_uleb_slice(wasm, &mut p)?;
            p = end_at(p, nlen, es.end)?;
            if p >= es.end {
                bail!("truncated export entry");
            }
            let kind = wasm[p];
            p += 1;
            let idx = read_uleb_u64(wasm, &mut p)? as u32;
            if kind == 0x03 {
                exported_globals.insert(idx);
            }
        }
    }

    let missing: Vec<u32> = mut_globals
        .into_iter()
        .filter(|idx| !exported_globals.contains(idx))
        .collect();
    if missing.is_empty() {
        return Ok(wasm.to_vec());
    }

    let mut out = Vec::with_capacity(wasm.len() + missing.len() * 32);
    out.extend_from_slice(&wasm[0..8]);

    let mut wrote_exports = false;
    for s in &sections {
        if s.id == 7 {
            let mut p = s.payload;
            let old_count = read_uleb_u64(wasm, &mut p)?;
            let old_entries = &wasm[p..s.end];

            let mut new_payload = Vec::with_capacity(old_entries.len() + missing.len() * 24 + 8);
            write_uleb(&mut new_payload, old_count + missing.len() as u64);
            new_payload.extend_from_slice(old_entries);
            for idx in &missing {
                let name = format!("__unkernel_rs_mg_{idx}");
                write_uleb(&mut new_payload, name.len() as u64);
                new_payload.extend_from_slice(name.as_bytes());
                new_payload.push(0x03);
                write_uleb(&mut new_payload, *idx as u64);
            }

            out.push(7);
            write_uleb(&mut out, new_payload.len() as u64);
            out.extend_from_slice(&new_payload);
            wrote_exports = true;
        } else {
            out.extend_from_slice(&wasm[s.start..s.end]);
        }
    }

    if !wrote_exports {
        bail!("wasm module has no export section");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_counts_and_offsets_are_checked_before_allocation() {
        assert!(Reader::new(&[2, 0, 0]).count(3).is_err());
        assert!(Reader::new(&[0xff; 10]).uleb().is_err());
        assert!(end_at(usize::MAX, 1, 16).is_err());
    }

    use crate::cache::{DEFAULT_SMP_SHA256, DEFAULT_UNKERNEL_VERSION, default_cache_dir};

    #[test]
    fn rejects_invalid_wasm_header() {
        assert!(unpack_smp_bundle(b"not-wasm").is_err());
    }

    #[test]
    fn unpack_cached_unkernel_bundle_matches_pinned_smp_sha256() {
        let bundle_path = default_cache_dir()
            .join(format!("v{DEFAULT_UNKERNEL_VERSION}"))
            .join("unkernel.wasm");
        if !bundle_path.exists() {
            return;
        }
        let bundle = std::fs::read(&bundle_path).expect("read cached unkernel.wasm");
        let unpacked = unpack_smp_bundle(&bundle).expect("unpack_smp_bundle");
        let hex: String = Sha256::digest(&unpacked.smp_wasm)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, DEFAULT_SMP_SHA256);
        assert!(!unpacked.initrd.is_empty());
        assert!(unpacked.cmdline.contains("console=hvc0"));
    }
}

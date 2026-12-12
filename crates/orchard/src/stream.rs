//! The stream disk wire format (design.md, "Wire format (v1)"): the host
//! writes a PUT (inputs, build directory, run.sh) before the VM starts and
//! reads the guest's OUT after it stopped. Everything read back is untrusted:
//! the header, the sha256 of the payload and the index are all checked before
//! any byte of a blob is used.

use crate::fetch::Sha256;
use crate::nar;
use crate::prewarm;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const DATA_OFF: u64 = 1 << 20;
const HEADER_SIZE: usize = 4096;
const MAGIC_PUT: &[u8; 8] = b"ORCHPUT1";
const MAGIC_OUT: &[u8; 8] = b"ORCHOUT1";
const VERSION: u32 = 1;
const MAX_INDEX: u64 = 16 << 20;
const MAX_COUNT: u64 = 65536;
const MAX_NAME: u64 = 255;
const KIND_STORE: u64 = 1;
const KIND_BUILD: u64 = 2;
const KIND_RUN: u64 = 3;
const KIND_OUTPUT: u64 = 4;
const IO_CHUNK: usize = 1 << 20;

pub type Nonce = [u8; 16];

pub fn new_nonce() -> io::Result<Nonce> {
    let mut n = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut n)?;
    Ok(n)
}

/// The nonce as `FRUN` carries it: 32 lower-case hex digits.
pub fn nonce_hex(n: &Nonce) -> String {
    n.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_nonce(s: &str) -> Result<Nonce, String> {
    let ok = s.len() == 32 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    if !ok {
        return Err(format!("nonce must be 32 lower-case hex digits, got {s:?}"));
    }
    let mut n = [0u8; 16];
    for (i, b) in n.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(n)
}

fn header(magic: &[u8; 8], nonce: &Nonce, payload_len: u64, index_off: u64, sha: &[u8; 32]) -> Vec<u8> {
    let mut h = vec![0u8; HEADER_SIZE];
    h[..8].copy_from_slice(magic);
    h[8..12].copy_from_slice(&VERSION.to_le_bytes());
    h[16..32].copy_from_slice(nonce);
    h[32..40].copy_from_slice(&payload_len.to_le_bytes());
    h[40..48].copy_from_slice(&index_off.to_le_bytes());
    h[48..80].copy_from_slice(sha);
    h
}

fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

fn pad(len: u64) -> u64 {
    (8 - len % 8) % 8
}

// --- PUT ---

/// What the guest needs for one build, in stream order.
pub struct PutPlan<'a> {
    pub outputs: &'a [String],
    /// Store path base names with the host paths their NARs are taken from.
    pub inputs: &'a [(String, PathBuf)],
    pub build_dir: &'a Path,
    pub run_sh: &'a [u8],
}

/// Writes the payload sequentially from `DATA_OFF`, hashing it and refusing
/// to grow past the stream disk.
struct PayloadWriter {
    out: BufWriter<File>,
    sha: Sha256,
    pos: u64,
    cap: u64,
}

impl Write for PayloadWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.cap - self.pos {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                format!("the PUT does not fit the {} MiB stream disk", (self.cap + DATA_OFF) >> 20),
            ));
        }
        let n = self.out.write(buf)?;
        self.sha.update(&buf[..n]);
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl PayloadWriter {
    fn pad(&mut self) -> io::Result<()> {
        let n = pad(self.pos) as usize;
        self.write_all(&[0u8; 8][..n])
    }

    /// A NAR blob, padded to 8 bytes; returns its offset and length.
    fn nar(&mut self, path: &Path) -> Result<(u64, u64), String> {
        let off = self.pos;
        if let Some(p) = nar::dump(path, self).map_err(|e| format!("PUT: {e}"))? {
            eprintln!(
                "orchard(ext): WARN: non-ASCII file name {}: HFSX stores names in NFD, \
                 the build may see it under a different name",
                p.display()
            );
        }
        let len = self.pos - off;
        self.pad().map_err(|e| format!("PUT: {e}"))?;
        Ok((off, len))
    }
}

fn put_index_entry(ix: &mut Vec<u8>, kind: u64, name: &str, off: u64, len: u64) {
    ix.extend_from_slice(&kind.to_le_bytes());
    ix.extend_from_slice(&(name.len() as u64).to_le_bytes());
    ix.extend_from_slice(name.as_bytes());
    ix.extend(std::iter::repeat_n(0u8, pad(name.len() as u64) as usize));
    ix.extend_from_slice(&off.to_le_bytes());
    ix.extend_from_slice(&len.to_le_bytes());
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PutSize {
    pub payload: u64,
    /// The NARs of the `inputs`: what the guest's store image lacked.
    pub store: u64,
}

/// Create the stream disk `path` (`O_EXCL`, 0600, sparse, `size` bytes) and
/// write the PUT: blobs, index, and the header block last.
pub fn write_put(path: &Path, size: u64, nonce: &Nonce, plan: &PutPlan) -> Result<PutSize, String> {
    let count = plan.outputs.len() + plan.inputs.len() + 2;
    if count as u64 > MAX_COUNT {
        return Err(format!("PUT: {count} entries exceed the limit of {MAX_COUNT}"));
    }
    if !fs::symlink_metadata(plan.build_dir).is_ok_and(|m| m.is_dir()) {
        return Err(format!("PUT: build directory {} is not a directory", plan.build_dir.display()));
    }
    let io_err = |e: io::Error| format!("PUT to {}: {e}", path.display());
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io_err)?;
    file.set_len(size).map_err(io_err)?;
    let mut data = file.try_clone().map_err(io_err)?;
    data.seek(SeekFrom::Start(DATA_OFF)).map_err(io_err)?;
    let mut w = PayloadWriter {
        out: BufWriter::with_capacity(IO_CHUNK, data),
        sha: Sha256::new(),
        pos: 0,
        cap: size.saturating_sub(DATA_OFF),
    };

    let mut ix = (count as u64).to_le_bytes().to_vec();
    for name in plan.outputs {
        put_index_entry(&mut ix, KIND_OUTPUT, name, 0, 0);
    }
    let mut store = 0;
    for (name, src) in plan.inputs {
        let (off, len) = w.nar(src)?;
        put_index_entry(&mut ix, KIND_STORE, name, off, len);
        store += len;
    }
    let (off, len) = w.nar(plan.build_dir)?;
    put_index_entry(&mut ix, KIND_BUILD, "", off, len);
    let off = w.pos;
    w.write_all(plan.run_sh).and_then(|_| w.pad()).map_err(io_err)?;
    put_index_entry(&mut ix, KIND_RUN, "", off, plan.run_sh.len() as u64);

    if ix.len() as u64 > MAX_INDEX {
        return Err(format!("PUT: the index exceeds {MAX_INDEX} bytes"));
    }
    let index_off = w.pos;
    w.write_all(&ix).map_err(io_err)?;
    w.flush().map_err(io_err)?;
    let payload_len = w.pos;
    let sha = w.sha.finalize();
    file.write_all_at(&header(MAGIC_PUT, nonce, payload_len, index_off, &sha), 0)
        .map_err(io_err)?;
    Ok(PutSize {
        payload: payload_len,
        store,
    })
}

// --- OUT ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutEntry {
    pub name: String,
    pub off: u64,
    pub len: u64,
}

/// A verified OUT stream: header, payload sha256 and index all checked.
pub struct OutStream {
    file: File,
    pub entries: Vec<OutEntry>,
}

impl OutStream {
    /// The exact `len` bytes of an entry's blob.
    pub fn blob(&self, e: &OutEntry) -> io::Result<impl Read> {
        let mut f = self.file.try_clone()?;
        f.seek(SeekFrom::Start(DATA_OFF + e.off))?;
        Ok(f.take(e.len))
    }
}

/// Check the header block against the stream disk size; returns
/// `(payload_len, index_off, sha256)`.
fn check_header(h: &[u8], nonce: &Nonce, size: u64) -> Result<(u64, u64, [u8; 32]), String> {
    if &h[..8] == MAGIC_PUT {
        return Err("the guest committed no outputs (the stream still holds the PUT)".into());
    }
    if &h[..8] != MAGIC_OUT {
        return Err("no OUT header on the stream disk".into());
    }
    if h[8..12] != VERSION.to_le_bytes() || h[12..16] != [0; 4] || h[80..].iter().any(|&b| b != 0) {
        return Err("OUT header: unknown version or non-zero reserved bytes".into());
    }
    if h[16..32] != nonce[..] {
        return Err("OUT header: nonce mismatch (not this build's outputs)".into());
    }
    let (payload_len, index_off) = (le64(&h[32..]), le64(&h[40..]));
    if payload_len > size.saturating_sub(DATA_OFF)
        || index_off > payload_len
        || index_off % 8 != 0
        || payload_len - index_off > MAX_INDEX
    {
        return Err("OUT header: payload or index range out of bounds".into());
    }
    Ok((payload_len, index_off, h[48..80].try_into().unwrap()))
}

struct Cursor<'a> {
    b: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn u64(&mut self) -> Result<u64, String> {
        if self.b.len() < 8 {
            return Err("OUT index: truncated".into());
        }
        let v = le64(self.b);
        self.b = &self.b[8..];
        Ok(v)
    }

    fn str(&mut self) -> Result<&'a [u8], String> {
        let n = self.u64()?;
        if n > MAX_NAME {
            return Err(format!("OUT index: name of {n} bytes"));
        }
        let total = (n + pad(n)) as usize;
        if self.b.len() < total {
            return Err("OUT index: truncated".into());
        }
        let (s, rest) = self.b.split_at(total);
        if s[n as usize..].iter().any(|&b| b != 0) {
            return Err("OUT index: non-zero padding".into());
        }
        self.b = rest;
        Ok(&s[..n as usize])
    }
}

/// Parse an OUT index, which must fill `ix` exactly and hold only STORE
/// entries with distinct store names and ordered, non-overlapping blobs below `index_off`.
fn parse_out_index(ix: &[u8], index_off: u64) -> Result<Vec<OutEntry>, String> {
    let mut c = Cursor { b: ix };
    let count = c.u64()?;
    if count > MAX_COUNT {
        return Err(format!("OUT index: {count} entries"));
    }
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    let mut end = 0u64;
    for _ in 0..count {
        let kind = c.u64()?;
        let name = c.str()?;
        let (off, len) = (c.u64()?, c.u64()?);
        if kind != KIND_STORE {
            return Err(format!("OUT index: entry of kind {kind}"));
        }
        let name = std::str::from_utf8(name)
            .ok()
            .filter(|n| prewarm::is_store_name(n))
            .ok_or_else(|| format!("OUT index: {:?} is not a store path name", String::from_utf8_lossy(name)))?;
        let blob_end = off.checked_add(len).filter(|&e| e <= index_off);
        let Some(blob_end) = blob_end.filter(|_| off % 8 == 0 && off >= end) else {
            return Err(format!("OUT index: bad blob range for {name}"));
        };
        if !seen.insert(name) {
            return Err(format!("OUT index: {name} appears twice"));
        }
        end = blob_end;
        entries.push(OutEntry { name: name.to_string(), off, len });
    }
    if !c.b.is_empty() {
        return Err("OUT index: bytes after the last entry".into());
    }
    Ok(entries)
}

/// Read and verify the OUT on the stream disk `path`.
pub fn read_out(path: &Path, nonce: &Nonce) -> Result<OutStream, String> {
    let io_err = |e: io::Error| format!("reading OUT from {}: {e}", path.display());
    let mut file = File::open(path).map_err(io_err)?;
    let size = file.metadata().map_err(io_err)?.len();
    let mut h = vec![0u8; HEADER_SIZE];
    file.read_exact(&mut h).map_err(io_err)?;
    let (payload_len, index_off, want_sha) = check_header(&h, nonce, size)?;

    file.seek(SeekFrom::Start(DATA_OFF)).map_err(io_err)?;
    let mut sha = Sha256::new();
    let mut ix = Vec::new();
    let mut buf = vec![0u8; IO_CHUNK];
    let mut pos = 0u64;
    while pos < payload_len {
        let n = (payload_len - pos).min(IO_CHUNK as u64) as usize;
        file.read_exact(&mut buf[..n]).map_err(io_err)?;
        sha.update(&buf[..n]);
        let skip = index_off.saturating_sub(pos).min(n as u64) as usize;
        ix.extend_from_slice(&buf[skip..n]);
        pos += n as u64;
    }
    if sha.finalize() != want_sha {
        return Err("OUT payload sha256 mismatch".into());
    }
    let entries = parse_out_index(&ix, index_off)?;
    Ok(OutStream { file, entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0c3m4rjqa8c3xvayqhp86n3y0y0xb1gv-a";
    const B: &str = "1c3m4rjqa8c3xvayqhp86n3y0y0xb1gv-b";

    fn index(entries: &[(u64, &str, u64, u64)]) -> Vec<u8> {
        let mut ix = (entries.len() as u64).to_le_bytes().to_vec();
        for &(kind, name, off, len) in entries {
            put_index_entry(&mut ix, kind, name, off, len);
        }
        ix
    }

    #[test]
    fn put_counts_only_the_store_inputs_as_image_misses() {
        let d = std::env::temp_dir().join(format!("orchard-putsize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("build")).unwrap();
        fs::write(d.join("build/source.tar"), vec![7u8; 100_000]).unwrap();
        fs::write(d.join(A), b"hello").unwrap();
        let plan = PutPlan {
            outputs: &[B.to_string()],
            inputs: &[(A.to_string(), d.join(A))],
            build_dir: &d.join("build"),
            run_sh: b"exit 0\n",
        };
        let size = write_put(&d.join("stream"), 4 << 20, &[0; 16], &plan).unwrap();
        // The NAR of a 5-byte regular file: seven length-prefixed, 8-byte
        // padded strings ("nix-archive-1" takes 16 bytes, every other one 8).
        assert_eq!(size.store, 8 + 16 + 6 * (8 + 8));
        assert!(size.payload > 100_000, "payload {}", size.payload);
        fs::remove_dir_all(&d).unwrap();
    }

    /// Each case breaks one rule of the OUT index (index_off = 64). The
    /// stream-interop check covers the rest of the attack list end to end.
    #[test]
    fn out_index_rejects_malformed_layouts() {
        let mut trailing = index(&[(KIND_STORE, A, 0, 8)]);
        trailing.extend_from_slice(&[0; 8]);
        let mut bad_pad = index(&[(KIND_STORE, A, 0, 8)]);
        bad_pad[16 + A.len()] = 1;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("unknown kind", index(&[(9, A, 0, 8)])),
            ("unaligned off", index(&[(KIND_STORE, A, 4, 8)])),
            ("overlap", index(&[(KIND_STORE, A, 0, 16), (KIND_STORE, B, 8, 8)])),
            ("past index_off", index(&[(KIND_STORE, A, 56, 16)])),
            ("trailing bytes", trailing),
            ("non-zero padding", bad_pad),
            ("truncated", index(&[(KIND_STORE, A, 0, 8)])[..30].to_vec()),
        ];
        for (what, ix) in cases {
            assert!(parse_out_index(&ix, 64).is_err(), "{what} was accepted");
        }
        let ok = index(&[(KIND_STORE, A, 0, 16), (KIND_STORE, B, 16, 48)]);
        assert_eq!(parse_out_index(&ok, 64).map(|e| e.len()), Ok(2));
    }
}

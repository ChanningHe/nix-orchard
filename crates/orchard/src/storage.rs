//! Disk storage helpers: instant FICLONE CoW clone (with sparse fallback),
//! pure-Rust QCOW2 v3 overlay creation, sparse extra store disk, and recursive
//! read-only tree removal.

use crate::sys;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const CLUSTER_BITS: u32 = 16;
const CLUSTER_SIZE: usize = 1 << CLUSTER_BITS; // 64 KiB
const QCOW2_MAGIC: u32 = 0x5146_49FB;
const QCOW2_VERSION: u32 = 3;
const HEADER_LEN: usize = 104;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneMethod {
    Reflink,
    SparseCopy,
}

impl CloneMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            CloneMethod::Reflink => "reflink",
            CloneMethod::SparseCopy => "sparse-copy",
        }
    }
}

pub fn is_qcow2(path: &Path) -> bool {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    u32::from_be_bytes(magic) == QCOW2_MAGIC
}

/// Read the GPT partition 1 UniquePartitionGUID from a raw disk image and format
/// it as a standard lowercase RFC 4122 UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
pub fn read_gpt_partition_uuid(path: &Path) -> Result<String, String> {
    let mut f = File::open(path)
        .map_err(|e| format!("failed to open disk image {} for GPT probe: {e}", path.display()))?;
    let mut hdr = [0u8; 92];
    f.seek(SeekFrom::Start(512))
        .and_then(|_| f.read_exact(&mut hdr))
        .map_err(|e| format!("failed to read GPT header from {}: {e}", path.display()))?;
    if &hdr[0..8] != b"EFI PART" {
        return Err(format!(
            "disk image {} does not have a valid GPT header (missing 'EFI PART')",
            path.display()
        ));
    }
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap());
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap());
    if num_entries == 0 || entry_size < 128 || entries_lba == 0 {
        return Err(format!(
            "disk image {} has invalid GPT partition table metadata",
            path.display()
        ));
    }
    let mut entry = [0u8; 128];
    f.seek(SeekFrom::Start(entries_lba.saturating_mul(512)))
        .and_then(|_| f.read_exact(&mut entry))
        .map_err(|e| format!("failed to read GPT partition 1 from {}: {e}", path.display()))?;
    if entry[0..16].iter().all(|&b| b == 0) {
        return Err(format!(
            "disk image {} has an empty GPT partition 1 entry",
            path.display()
        ));
    }
    let g = &entry[16..32];
    if g.iter().all(|&b| b == 0) {
        return Err(format!(
            "disk image {} has an all-zero GPT partition 1 UUID",
            path.display()
        ));
    }
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    // XNU IOKit GPTSCHEME publishes IOMedia UUID in UPPERCASE and matches case-sensitively.
    Ok(format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    ))
}

/// Clone `src` to `dst` using instant `FICLONE` reflink when supported,
/// transparently falling back to a sparse-aware file copy.
pub fn clone_disk_cow(src: &Path, dst: &Path) -> io::Result<CloneMethod> {
    if sys::reflink_file(src, dst).is_ok() {
        return Ok(CloneMethod::Reflink);
    }
    copy_sparse(src, dst)?;
    Ok(CloneMethod::SparseCopy)
}

/// Sparse-aware file copy skipping all-zero 64 KiB blocks.
pub fn copy_sparse(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut in_f = File::open(src)?;
    let total_len = in_f.metadata()?.len();
    let mut out_f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;

    let mut buf = vec![0u8; 64 * 1024];
    let mut pos: u64 = 0;
    while pos < total_len {
        let n = match in_f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if chunk.iter().all(|&b| b == 0) {
            out_f.seek(SeekFrom::Current(n as i64))?;
        } else {
            out_f.write_all(chunk)?;
        }
        pos += n as u64;
    }
    out_f.set_len(total_len)?;
    out_f.flush()
}

/// Create a minimal empty QCOW2 v3 CoW overlay pointing to a raw or qcow2 backing file.
/// Zero QEMU dependency; matches Cloud Hypervisor `image_type=qcow2,backing_files=on`.
pub fn create_qcow2_v3_overlay(backing: &Path, out: &Path) -> io::Result<()> {
    let backing_abs = fs::canonicalize(backing)?;
    let meta = fs::metadata(&backing_abs)?;
    let mut bf = File::open(&backing_abs)?;
    let mut magic_hdr = [0u8; 32];
    let read_n = bf.read(&mut magic_hdr)?;

    let (virtual_size, backing_fmt): (u64, &[u8]) =
        if read_n >= 32 && u32::from_be_bytes([magic_hdr[0], magic_hdr[1], magic_hdr[2], magic_hdr[3]]) == QCOW2_MAGIC {
            let sz = u64::from_be_bytes([
                magic_hdr[24],
                magic_hdr[25],
                magic_hdr[26],
                magic_hdr[27],
                magic_hdr[28],
                magic_hdr[29],
                magic_hdr[30],
                magic_hdr[31],
            ]);
            (sz, b"qcow2")
        } else {
            (meta.len(), b"raw")
        };

    if virtual_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("backing file is empty: {}", backing_abs.display()),
        ));
    }

    let backing_str = backing_abs.to_string_lossy();
    let backing_bytes = backing_str.as_bytes();

    // Header extension: backing file format (magic 0xe2792aca) padded to 8 bytes + end marker
    let pad_len = (8 - (backing_fmt.len() % 8)) % 8;
    let mut exts = Vec::with_capacity(8 + backing_fmt.len() + pad_len + 8);
    exts.extend_from_slice(&0xE279_2ACAu32.to_be_bytes());
    exts.extend_from_slice(&(backing_fmt.len() as u32).to_be_bytes());
    exts.extend_from_slice(backing_fmt);
    exts.resize(exts.len() + pad_len, 0u8);
    exts.extend_from_slice(&0u32.to_be_bytes());
    exts.extend_from_slice(&0u32.to_be_bytes());

    let backing_offset = (HEADER_LEN + exts.len()) as u64;
    let backing_size = backing_bytes.len() as u32;
    if (backing_offset as usize) + backing_bytes.len() > CLUSTER_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "backing file path exceeds single QCOW2 cluster",
        ));
    }

    // L2 entries per cluster = 65536 / 8 = 8192; each L1 entry covers 512 MiB
    let l2_coverage = (CLUSTER_SIZE as u64 / 8) * (CLUSTER_SIZE as u64);
    let l1_size = virtual_size.div_ceil(l2_coverage).max(1) as u32;
    let l1_clusters = ((l1_size as usize) * 8).div_ceil(CLUSTER_SIZE).max(1);

    let refcount_table_offset = CLUSTER_SIZE as u64;
    let refcount_block_offset = (2 * CLUSTER_SIZE) as u64;
    let l1_table_offset = (3 * CLUSTER_SIZE) as u64;
    let total_clusters = 3 + l1_clusters;

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&QCOW2_MAGIC.to_be_bytes()); // 0..4
    header.extend_from_slice(&QCOW2_VERSION.to_be_bytes()); // 4..8
    header.extend_from_slice(&backing_offset.to_be_bytes()); // 8..16
    header.extend_from_slice(&backing_size.to_be_bytes()); // 16..20
    header.extend_from_slice(&CLUSTER_BITS.to_be_bytes()); // 20..24
    header.extend_from_slice(&virtual_size.to_be_bytes()); // 24..32
    header.extend_from_slice(&0u32.to_be_bytes()); // 32..36 crypt_method
    header.extend_from_slice(&l1_size.to_be_bytes()); // 36..40
    header.extend_from_slice(&l1_table_offset.to_be_bytes()); // 40..48
    header.extend_from_slice(&refcount_table_offset.to_be_bytes()); // 48..56
    header.extend_from_slice(&1u32.to_be_bytes()); // 56..60 refcount_table_clusters
    header.extend_from_slice(&0u32.to_be_bytes()); // 60..64 nb_snapshots
    header.extend_from_slice(&0u64.to_be_bytes()); // 64..72 snapshots_offset
    header.extend_from_slice(&0u64.to_be_bytes()); // 72..80 incompatible_features
    header.extend_from_slice(&0u64.to_be_bytes()); // 80..88 compatible_features
    header.extend_from_slice(&0u64.to_be_bytes()); // 88..96 autoclear_features
    header.extend_from_slice(&4u32.to_be_bytes()); // 96..100 refcount_order (16-bit)
    header.extend_from_slice(&(HEADER_LEN as u32).to_be_bytes()); // 100..104
    debug_assert_eq!(header.len(), HEADER_LEN);

    let mut buf = vec![0u8; total_clusters * CLUSTER_SIZE];
    buf[0..HEADER_LEN].copy_from_slice(&header);
    buf[HEADER_LEN..HEADER_LEN + exts.len()].copy_from_slice(&exts);
    let bo = backing_offset as usize;
    buf[bo..bo + backing_bytes.len()].copy_from_slice(backing_bytes);

    // Refcount table entry 0 -> refcount_block_offset
    let rto = refcount_table_offset as usize;
    buf[rto..rto + 8].copy_from_slice(&refcount_block_offset.to_be_bytes());

    // Mark metadata clusters 0..(total_clusters - 1) as refcount = 1 (u16 BE)
    let rbo = refcount_block_offset as usize;
    for idx in 0..total_clusters {
        let off = rbo + idx * 2;
        buf[off..off + 2].copy_from_slice(&1u16.to_be_bytes());
    }

    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = out.with_extension(format!("qcow2.tmp.{}", sys::current_pid()));
    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&buf)?;
        f.flush()?;
        fs::rename(&tmp, out)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Ensure a sparse raw disk of `gib` GiB exists at `path`.
pub fn ensure_sparse_disk(path: &Path, gib: u64) -> io::Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    f.set_len(gib * 1024 * 1024 * 1024)?;
    Ok(())
}

/// Recursively make entries writable and remove a file/symlink/directory tree.
/// Required for cleaning partial Nix outputs that may have 0444/0555 permissions.
pub fn make_writable_and_remove_all(path: &Path) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        if !meta.file_type().is_symlink() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_file(path);
        return;
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            make_writable_and_remove_all(&entry.path());
        }
    }
    let _ = fs::remove_dir(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "orchard-storage-test-{}-{}-{}",
            sys::current_pid(),
            nanos,
            tag
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn cloned_disk_matches_a_source_with_data_between_holes() {
        let dir = tmp_dir("clone-extents");
        let (src, dst) = (dir.join("src.raw"), dir.join("dst.raw"));
        let mib = 1024 * 1024;
        let mut f = File::create(&src).unwrap();
        f.write_all(&[0xa5; 4096]).unwrap();
        f.seek(SeekFrom::Start(5 * mib)).unwrap();
        f.write_all(&[0x5a; 4096]).unwrap();
        f.set_len(9 * mib).unwrap();
        drop(f);

        clone_disk_cow(&src, &dst).unwrap();

        assert_eq!(fs::read(&dst).unwrap(), fs::read(&src).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn creates_valid_qcow2_v3_overlay() {
        let dir = tmp_dir("qcow2");
        let base = dir.join("base.raw");
        let overlay = dir.join("overlay.qcow2");
        ensure_sparse_disk(&base, 0).unwrap();
        // Make 64 MiB sparse base
        OpenOptions::new()
            .write(true)
            .open(&base)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();

        create_qcow2_v3_overlay(&base, &overlay).unwrap();
        assert!(is_qcow2(&overlay));
        assert!(!is_qcow2(&base));

        let bytes = fs::read(&overlay).unwrap();
        assert_eq!(&bytes[0..8], &[0x51, 0x46, 0x49, 0xFB, 0x00, 0x00, 0x00, 0x03]);
        // Virtual size at offset 24..32 == 64 MiB
        let vsize = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        assert_eq!(vsize, 64 * 1024 * 1024);

        // Chained overlay on top of qcow2 backing also detects qcow2 format
        let overlay2 = dir.join("overlay2.qcow2");
        create_qcow2_v3_overlay(&overlay, &overlay2).unwrap();
        let bytes2 = fs::read(&overlay2).unwrap();
        assert!(bytes2.windows(5).any(|w| w == b"qcow2"));

        make_writable_and_remove_all(&dir);
        assert!(!dir.exists());
    }

    #[test]
    fn sparse_copy_preserves_content_and_size() {
        let dir = tmp_dir("sparse");
        let src = dir.join("src.raw");
        let dst = dir.join("dst.raw");
        {
            let mut f = File::create(&src).unwrap();
            f.write_all(b"HEAD").unwrap();
            f.seek(SeekFrom::Start(256 * 1024)).unwrap();
            f.write_all(b"TAIL").unwrap();
            f.set_len(512 * 1024).unwrap();
        }
        copy_sparse(&src, &dst).unwrap();
        assert_eq!(fs::read(&src).unwrap(), fs::read(&dst).unwrap());
        make_writable_and_remove_all(&dir);
    }

    #[test]
    fn reads_gpt_partition_1_uuid() {
        let dir = tmp_dir("gpt-uuid");
        let img = dir.join("disk.img");
        let mut data = vec![0u8; 4096];
        // LBA 1: GPT header
        data[512..520].copy_from_slice(b"EFI PART");
        data[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes()); // entries_lba = 2
        data[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes()); // num_entries
        data[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes()); // entry_size
        // LBA 2: Partition 1 type GUID (non-zero) + UniquePartitionGUID for
        // 11111111-2222-3333-4444-555555555555 (mixed-endian)
        data[1024..1040].copy_from_slice(&[1u8; 16]);
        let mixed: [u8; 16] = [
            0xdd, 0xcc, 0xbb, 0xaa, // LE u32 -> AABBCCDD
            0xff, 0xee, // LE u16 -> EEFF
            0x33, 0x33, // LE u16 -> 3333
            0x44, 0xab, // BE -> 44AB
            0xcd, 0xef, 0x55, 0x55, 0x55, 0x55, // BE
        ];
        data[1024 + 16..1024 + 32].copy_from_slice(&mixed);
        fs::write(&img, &data).unwrap();

        assert_eq!(
            read_gpt_partition_uuid(&img).unwrap(),
            "AABBCCDD-EEFF-3333-44AB-CDEF55555555"
        );

        // Corrupt signature fails cleanly
        data[512..520].copy_from_slice(b"NOT A PT");
        fs::write(&img, &data).unwrap();
        assert!(read_gpt_partition_uuid(&img).is_err());

        make_writable_and_remove_all(&dir);
    }
}

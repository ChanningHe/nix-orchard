//! Automatic zero-config provisioning for `nix-orchard`:
//! - Reads matching Apple IPSW URL from `apple-kc-kit`'s `kit.json` (or explicit override)
//! - Downloads only the ~356 MiB `RestoreRamDisk` via `ipsw extract --remote --dmg rdisk`
//! - Unwraps the 27-byte ASN.1 DER `IM4P` header in pure Rust (streaming)
//! - Caches the `VirtualMac2,1` SystemOS cryptex (`.aea` + FCS `.pem`) from the same IPSW and
//!   decrypts it per provision run; the helper VM installs its dyld shared cache
//! - Converts APFS -> Journaled HFS+ + optional non-PAC rewrite + Darwin guest tools
//!   inside a ~5s unprivileged Cloud Hypervisor helper VM (zero QEMU, zero host root/FUSE)

use crate::ch;
use crate::config::{Config, Mode, NoPacMode};
use crate::external_builder;
use crate::fetch;
use crate::json;
use crate::storage;
use crate::sys::{self, FileLock};
use crate::vmm::ManagedChild;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The KernelCollection is built for `vma2`, so the dyld shared cache must come
/// from the matching virtual-Mac SystemOS cryptex of the same IPSW.
const SYSTEMOS_DEVICE: &str = "VirtualMac2,1";
const MIB: u64 = 1024 * 1024;
/// Decrypted SystemOS DMG (~2.7 GiB) plus the unwrapped RestoreRamDisk (~0.4 GiB).
const PROVISION_HEADROOM_BYTES: u64 = 3 * 1024 * MIB;
/// Encrypted SystemOS cryptex download (2.3 GiB measured for 26B123), rounded up.
const SYSTEMOS_AEA_DOWNLOAD_BYTES: u64 = 2356 * MIB;
/// apfs-fuse inflates a decmpfs-compressed file whole in RAM on open; the
/// largest dyld subcache (`.dyldlinkedit`) is 1.6 GiB for 26B123.
const PROVISION_VM_MEMORY_MIB: u64 = 3072;
/// 3x the measured helper VM run (111 s for 26B123 with nopac), rounded up to 30 s.
const PROVISION_VM_TIMEOUT_SECS: u64 = 360;

#[derive(Debug, Clone)]
enum IpswSource {
    RemoteIpsw(String),
    LocalIpsw(PathBuf),
    LocalRamdisk(PathBuf),
}

impl IpswSource {
    fn fingerprint_key(&self) -> String {
        match self {
            IpswSource::RemoteIpsw(u) => format!("remote-ipsw:{u}"),
            IpswSource::LocalIpsw(p) => {
                format!("local-ipsw:{}:{}", p.display(), crate::config::file_stat_sig(p))
            }
            IpswSource::LocalRamdisk(p) => {
                format!("local-rdsk:{}:{}", p.display(), crate::config::file_stat_sig(p))
            }
        }
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        storage::make_writable_and_remove_all(&self.0);
    }
}

/// Detect whether the host CPU lacks ARMv8.3 Pointer Authentication (`paca`).
pub fn host_needs_nopac(mode: NoPacMode) -> bool {
    match mode {
        NoPacMode::Always => true,
        NoPacMode::Never => false,
        NoPacMode::Auto => {
            let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") else {
                return true;
            };
            !cpuinfo_has_feature(&cpuinfo, "paca")
        }
    }
}

fn cpuinfo_has_feature(cpuinfo: &str, feat: &str) -> bool {
    for line in cpuinfo.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Features") {
                return v.split_whitespace().any(|tok| tok == feat);
            }
        }
    }
    false
}

/// Read the matching IPSW URL from `kit.json` extracted alongside `kc-free.bin`.
pub fn read_ipsw_from_kit_json(cfg: &Config) -> Option<String> {
    let mut candidates = vec![cfg.resolved_kit_json_path()];
    if let Some(parent) = cfg.resolved_kc_path().parent() {
        candidates.push(parent.join("kit.json"));
    }
    for path in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = json::parse(&raw) else {
            continue;
        };
        if let Some(url) = val.get_str("ipsw") {
            if !url.is_empty() {
                return Some(url.to_string());
            }
        }
    }
    None
}

fn resolve_ipsw_source(cfg: &Config) -> Result<IpswSource, String> {
    if let Some(p) = &cfg.provisioning.ipsw_path {
        if !p.is_file() {
            return Err(format!(
                "provisioning.ipsw_path not found: {}",
                p.display()
            ));
        }
        let s = p.to_string_lossy().to_ascii_lowercase();
        if s.ends_with(".ipsw") || s.ends_with(".zip") {
            return Ok(IpswSource::LocalIpsw(p.clone()));
        }
        return Ok(IpswSource::LocalRamdisk(p.clone()));
    }
    if let Some(url) = &cfg.provisioning.ipsw_url {
        return Ok(IpswSource::RemoteIpsw(url.clone()));
    }
    if let Some(url) = read_ipsw_from_kit_json(cfg) {
        return Ok(IpswSource::RemoteIpsw(url));
    }
    Err(
        "could not determine Apple IPSW URL: kit.json not found alongside kernelCollection and provisioning.ipswUrl/ipswPath is unset"
            .into(),
    )
}

fn read_der_tlv_header<R: Read>(r: &mut R) -> Result<(u8, u64), String> {
    let mut tb = [0u8; 2];
    r.read_exact(&mut tb)
        .map_err(|e| format!("truncated DER TLV header: {e}"))?;
    let tag = tb[0];
    let len_byte = tb[1];
    if len_byte & 0x80 == 0 {
        return Ok((tag, len_byte as u64));
    }
    let count = (len_byte & 0x7f) as usize;
    if count == 0 || count > 8 {
        return Err(format!("invalid DER length octet 0x{len_byte:02x}"));
    }
    let mut len_bytes = [0u8; 8];
    r.read_exact(&mut len_bytes[8 - count..])
        .map_err(|e| format!("truncated DER length bytes: {e}"))?;
    Ok((tag, u64::from_be_bytes(len_bytes)))
}

fn read_der_ia5string<R: Read>(r: &mut R, max_len: u64) -> Result<String, String> {
    let (tag, len) = read_der_tlv_header(r)?;
    if tag != 0x16 {
        return Err(format!("expected DER IA5String (0x16), got 0x{tag:02x}"));
    }
    if len > max_len {
        return Err(format!("DER IA5String too long ({len} > {max_len})"));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)
        .map_err(|e| format!("truncated DER IA5String body: {e}"))?;
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in IM4P header: {e}"))
}

/// Unwrap an Apple ASN.1 DER `IM4P` RestoreRamDisk (`rdsk`) into a raw APFS container file.
/// If `src` is already a raw APFS container (`NXSB` at offset 32), clones/copies it directly.
pub fn unwrap_im4p_to_file(src: &Path, dst: &Path) -> Result<u64, String> {
    let mut in_f = File::open(src)
        .map_err(|e| format!("failed to open ramdisk {}: {e}", src.display()))?;
    let mut probe = [0u8; 64];
    let n = in_f
        .read(&mut probe)
        .map_err(|e| format!("failed to probe ramdisk {}: {e}", src.display()))?;
    if n >= 36 && &probe[32..36] == b"NXSB" {
        drop(in_f);
        storage::clone_disk_cow(src, dst)
            .map_err(|e| format!("failed to copy raw APFS ramdisk: {e}"))?;
        let sz = fs::metadata(dst).map(|m| m.len()).unwrap_or(0);
        return Ok(sz);
    }

    in_f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek failed on {}: {e}", src.display()))?;

    let (seq_tag, _seq_len) = read_der_tlv_header(&mut in_f)?;
    if seq_tag != 0x30 {
        return Err(format!(
            "ramdisk {} is neither raw APFS nor IM4P DER SEQUENCE (got 0x{seq_tag:02x})",
            src.display()
        ));
    }
    let magic = read_der_ia5string(&mut in_f, 16)?;
    if magic != "IM4P" {
        return Err(format!("expected IM4P magic, got '{magic}'"));
    }
    let _fourcc = read_der_ia5string(&mut in_f, 16)?;
    let _desc = read_der_ia5string(&mut in_f, 256)?;
    let (oct_tag, payload_len) = read_der_tlv_header(&mut in_f)?;
    if oct_tag != 0x04 {
        return Err(format!(
            "expected IM4P payload OCTET STRING (0x04), got 0x{oct_tag:02x}"
        ));
    }
    if payload_len < 4096 {
        return Err(format!("IM4P payload unexpectedly small ({payload_len} bytes)"));
    }

    let mut out_f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|e| format!("failed to create {}: {e}", dst.display()))?;

    let mut buf = vec![0u8; 256 * 1024];
    let mut remaining = payload_len;
    let mut first_block_checked = false;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let got = in_f
            .read(&mut buf[..want])
            .map_err(|e| format!("read error unwrapping IM4P: {e}"))?;
        if got == 0 {
            let _ = fs::remove_file(dst);
            return Err(format!(
                "unexpected EOF unwrapping IM4P ({remaining} bytes remaining)"
            ));
        }
        if !first_block_checked && got >= 36 {
            first_block_checked = true;
            if &buf[32..36] != b"NXSB" {
                let _ = fs::remove_file(dst);
                return Err(
                    "unwrapped IM4P payload does not start with APFS NXSB superblock (compressed or encrypted ramdisk?)"
                        .into(),
                );
            }
        }
        out_f
            .write_all(&buf[..got])
            .map_err(|e| format!("write error unwrapping IM4P: {e}"))?;
        remaining -= got as u64;
    }
    out_f
        .flush()
        .map_err(|e| format!("flush error on {}: {e}", dst.display()))?;
    Ok(payload_len)
}

fn find_largest_file(dir: &Path, suffix: &str) -> Result<PathBuf, String> {
    let mut best: Option<(u64, PathBuf)> = None;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = fs::read_dir(&d)
            .map_err(|e| format!("read_dir {} failed: {e}", d.display()))?;
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if name.ends_with(suffix) {
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                if best.as_ref().map(|(b, _)| sz > *b).unwrap_or(true) {
                    best = Some((sz, p));
                }
            }
        }
    }
    best.map(|(_, p)| p).ok_or_else(|| {
        format!(
            "ipsw did not produce any '*{suffix}' file in {}",
            dir.display()
        )
    })
}

fn ensure_ramdisk_cached(
    cfg: &Config,
    source: &IpswSource,
    force: bool,
    progress: &mut dyn FnMut(&str, &str),
) -> Result<PathBuf, String> {
    if let IpswSource::LocalRamdisk(p) = source {
        fetch::verify_sha256(p, cfg.provisioning.ramdisk_sha256.as_deref())?;
        return Ok(p.clone());
    }

    let cache_dir = cfg.state_dir.join("cache");
    fs::create_dir_all(&cache_dir)
        .map_err(|e| format!("failed to create {}: {e}", cache_dir.display()))?;
    let key_hash = &fetch::sha256_hex(source.fingerprint_key().as_bytes())[..16];
    let cached_dmg = cache_dir.join(format!("ramdisk-{key_hash}.dmg"));
    let meta_path = cache_dir.join(format!("ramdisk-{key_hash}.dmg.meta"));
    let expected_meta = format!(
        "{}|sha256={}",
        source.fingerprint_key(),
        cfg.provisioning.ramdisk_sha256.as_deref().unwrap_or("")
    );

    if !force && cached_dmg.is_file() {
        if let Ok(existing) = fs::read_to_string(&meta_path) {
            if existing.trim() == expected_meta {
                eprintln!(
                    "orchard(provision): using cached RestoreRamDisk {}",
                    cached_dmg.display()
                );
                return Ok(cached_dmg);
            }
        }
    }

    let extract_tmp = cache_dir.join(format!(".ipsw-extract-{}", sys::current_pid()));
    storage::make_writable_and_remove_all(&extract_tmp);
    fs::create_dir_all(&extract_tmp)
        .map_err(|e| format!("failed to create {}: {e}", extract_tmp.display()))?;
    let _guard = TempDirGuard(extract_tmp.clone());

    let mut cmd = Command::new(&cfg.tools.ipsw);
    cmd.args(["extract", "--dmg", "rdisk", "--flat", "--no-color", "-o"])
        .arg(&extract_tmp);
    match source {
        IpswSource::RemoteIpsw(url) => {
            progress(
                "downloading_ramdisk",
                "downloading macOS RestoreRamDisk (~356 MiB) via HTTP range",
            );
            eprintln!("orchard(provision): extracting RestoreRamDisk from {url} ...");
            cmd.arg("--remote").arg(url);
        }
        IpswSource::LocalIpsw(path) => {
            progress(
                "downloading_ramdisk",
                "extracting macOS RestoreRamDisk from local IPSW",
            );
            eprintln!(
                "orchard(provision): extracting RestoreRamDisk from {} ...",
                path.display()
            );
            cmd.arg(path);
        }
        IpswSource::LocalRamdisk(_) => unreachable!(),
    }
    cmd.stdin(Stdio::null());
    sys::configure_child_isolation(&mut cmd, false);

    let status = cmd
        .status()
        .map_err(|e| format!("failed to run {}: {e}", cfg.tools.ipsw))?;
    if !status.success() {
        return Err(format!("ipsw extract --dmg rdisk failed with {status}"));
    }

    let dmg = find_largest_file(&extract_tmp, ".dmg")?;
    fetch::verify_sha256(&dmg, cfg.provisioning.ramdisk_sha256.as_deref())?;

    let tmp_cached = cache_dir.join(format!("ramdisk-{key_hash}.dmg.tmp.{}", sys::current_pid()));
    if fs::rename(&dmg, &tmp_cached).is_err() {
        storage::clone_disk_cow(&dmg, &tmp_cached)
            .map_err(|e| format!("failed to stage ramdisk cache: {e}"))?;
    }
    let _ = fs::set_permissions(&tmp_cached, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp_cached, &cached_dmg)
        .map_err(|e| format!("failed to commit ramdisk cache {}: {e}", cached_dmg.display()))?;
    let _ = fs::write(&meta_path, &expected_meta);
    let _ = fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o644));

    Ok(cached_dmg)
}

/// The IPSW that carries the SystemOS cryptex: the RestoreRamDisk's own IPSW, or,
/// for a bare local ramdisk, the URL override / kit.json IPSW.
fn resolve_systemos_source(cfg: &Config, rdisk_source: &IpswSource) -> Result<IpswSource, String> {
    match rdisk_source {
        IpswSource::LocalRamdisk(_) => cfg
            .provisioning
            .ipsw_url
            .clone()
            .or_else(|| read_ipsw_from_kit_json(cfg))
            .map(IpswSource::RemoteIpsw)
            .ok_or_else(|| {
                "provisioning.ipswPath is a bare RestoreRamDisk; the SystemOS cryptex needs an IPSW (kit.json or provisioning.ipswUrl)"
                    .into()
            }),
        other => Ok(other.clone()),
    }
}

/// Build id from Apple's `<Product>_<version>_<build>_Restore.ipsw` naming, or a
/// fingerprint hash when the name does not follow it.
fn ipsw_build_id(source: &IpswSource) -> String {
    let name = match source {
        IpswSource::RemoteIpsw(url) => {
            let path = url.split(['?', '#']).next().unwrap_or("");
            path.rsplit('/').next().unwrap_or("").to_string()
        }
        IpswSource::LocalIpsw(p) | IpswSource::LocalRamdisk(p) => p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    name.strip_suffix("_Restore.ipsw")
        .and_then(|stem| stem.rsplit_once('_'))
        .map(|(_, build)| build)
        .filter(|b| !b.is_empty() && b.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(String::from)
        .unwrap_or_else(|| fetch::sha256_hex(source.fingerprint_key().as_bytes())[..16].to_string())
}

/// Run `ipsw extract <args> --device VirtualMac2,1` into a scratch directory next
/// to `dest` and atomically rename the largest `*suffix` output onto `dest`.
fn extract_ipsw_member(
    ipsw: &str,
    source: &IpswSource,
    args: &[&str],
    suffix: &str,
    mode: u32,
    dest: &Path,
) -> Result<(), String> {
    let dest_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let scratch = dest.with_file_name(format!(".{dest_name}.extract.{}", sys::current_pid()));
    storage::make_writable_and_remove_all(&scratch);
    fs::create_dir_all(&scratch)
        .map_err(|e| format!("failed to create {}: {e}", scratch.display()))?;
    let _guard = TempDirGuard(scratch.clone());
    // ipsw writes the FCS private key 0644; keep it unreachable until chmod.
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to chmod {}: {e}", scratch.display()))?;

    let mut cmd = Command::new(ipsw);
    cmd.arg("extract")
        .args(args)
        .args(["--device", SYSTEMOS_DEVICE, "--no-color", "-o"])
        .arg(&scratch);
    match source {
        IpswSource::RemoteIpsw(url) => cmd.arg("--remote").arg(url),
        IpswSource::LocalIpsw(path) => cmd.arg(path),
        IpswSource::LocalRamdisk(path) => {
            return Err(format!(
                "cannot extract SystemOS from bare ramdisk {}",
                path.display()
            ))
        }
    };
    cmd.stdin(Stdio::null());
    sys::configure_child_isolation(&mut cmd, false);
    let status = cmd
        .status()
        .map_err(|e| format!("failed to run {ipsw}: {e}"))?;
    if !status.success() {
        return Err(format!(
            "ipsw extract {} failed with {status}",
            args.join(" ")
        ));
    }

    let out = find_largest_file(&scratch, suffix)?;
    fs::set_permissions(&out, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed to chmod {}: {e}", out.display()))?;
    fs::rename(&out, dest).map_err(|e| format!("failed to commit {}: {e}", dest.display()))
}

fn systemos_cache_paths(source: &IpswSource, cache_dir: &Path) -> (PathBuf, PathBuf) {
    let build = ipsw_build_id(source);
    (
        cache_dir.join(format!("systemos-{build}.dmg.aea")),
        cache_dir.join(format!("systemos-{build}.pem")),
    )
}

/// Ensure `cache_dir/systemos-<build>.dmg.aea` and its FCS key `.pem` exist.
/// Both are kept across runs so a provision-initrd change does not re-download 2.3 GiB;
/// `force` (`orchard fetch --force`) refetches them.
fn ensure_systemos_cached(
    ipsw: &str,
    source: &IpswSource,
    cache_dir: &Path,
    force: bool,
    progress: &mut dyn FnMut(&str, &str),
) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(cache_dir)
        .map_err(|e| format!("failed to create {}: {e}", cache_dir.display()))?;
    let (aea, pem) = systemos_cache_paths(source, cache_dir);

    if !force && aea.is_file() {
        eprintln!(
            "orchard(provision): using cached SystemOS cryptex {}",
            aea.display()
        );
    } else {
        progress(
            "downloading_systemos",
            "downloading macOS SystemOS cryptex (~2.3 GiB) for the dyld shared cache",
        );
        eprintln!(
            "orchard(provision): extracting SystemOS cryptex ({SYSTEMOS_DEVICE}) -> {}",
            aea.display()
        );
        extract_ipsw_member(ipsw, source, &["--dmg", "sys"], ".aea", 0o644, &aea)?;
    }
    if force || !pem.is_file() {
        eprintln!(
            "orchard(provision): fetching SystemOS AEA key -> {}",
            pem.display()
        );
        extract_ipsw_member(ipsw, source, &["--fcs-key"], ".pem", 0o600, &pem)?;
    }
    Ok((aea, pem))
}

fn check_apfs_container(path: &Path) -> Result<(), String> {
    let mut head = [0u8; 36];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if &head[32..36] != b"NXSB" {
        return Err(format!(
            "{} is not a raw APFS container (no NXSB at offset 32)",
            path.display()
        ));
    }
    Ok(())
}

/// Decrypted SystemOS DMG; its scratch directory is removed on drop, so the
/// 2.7 GiB plaintext never outlives the provision run on any path.
struct DecryptedDmg {
    path: PathBuf,
    _dir: TempDirGuard,
}

fn decrypt_systemos_dmg(
    ipsw: &str,
    aea: &Path,
    pem: &Path,
    out_dir: &Path,
) -> Result<DecryptedDmg, String> {
    storage::make_writable_and_remove_all(out_dir);
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let dir = TempDirGuard(out_dir.to_path_buf());

    let mut cmd = Command::new(ipsw);
    cmd.args(["fw", "aea", "--no-color", "-p"])
        .arg(pem)
        .arg("-o")
        .arg(out_dir)
        .arg(aea)
        .stdin(Stdio::null());
    sys::configure_child_isolation(&mut cmd, false);
    let status = cmd
        .status()
        .map_err(|e| format!("failed to run {ipsw}: {e}"))?;
    if !status.success() {
        return Err(format!(
            "ipsw fw aea failed to decrypt {} with {status}",
            aea.display()
        ));
    }
    let path = find_largest_file(out_dir, "")?;
    check_apfs_container(&path)?;
    Ok(DecryptedDmg { path, _dir: dir })
}

/// MiB missing on the state filesystem for one provision run, per the peak
/// `new image + 3 GiB scratch + existing image + pending download` estimate.
fn space_shortfall_mib(
    available: u64,
    image_size_mib: u64,
    existing_image_bytes: u64,
    download_bytes: u64,
) -> Option<u64> {
    let needed = image_size_mib
        .saturating_mul(MIB)
        .saturating_add(PROVISION_HEADROOM_BYTES)
        .saturating_add(existing_image_bytes)
        .saturating_add(download_bytes);
    (needed > available).then(|| (needed - available).div_ceil(MIB))
}

fn preflight_host_space(cfg: &Config, dest_img: &Path, download_bytes: u64) -> Result<(), String> {
    let available = sys::available_bytes(&cfg.state_dir)
        .map_err(|e| format!("statvfs {} failed: {e}", cfg.state_dir.display()))?;
    let existing = fs::metadata(dest_img)
        .map(|m| m.blocks() * 512)
        .unwrap_or(0);
    match space_shortfall_mib(
        available,
        cfg.provisioning.image_size_mib,
        existing,
        download_bytes,
    ) {
        None => Ok(()),
        Some(missing) => Err(format!(
            "not enough space on {} to provision: {missing} MiB short ({} MiB free; need image {} MiB + 3072 MiB scratch + existing image {} MiB + SystemOS download {} MiB)",
            cfg.state_dir.display(),
            available / MIB,
            cfg.provisioning.image_size_mib,
            existing.div_ceil(MIB),
            download_bytes / MIB
        )),
    }
}

fn generate_random_uuid() -> Result<String, String> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map_err(|e| format!("failed to read /proc/sys/kernel/random/uuid: {e}"))?;
    let u = raw.trim().to_ascii_uppercase();
    if u.len() != 36 {
        return Err(format!("unexpected kernel UUID '{u}'"));
    }
    Ok(u)
}

fn build_hfs_image_via_ch(
    cfg: &Config,
    ramdisk_dmg: &Path,
    systemos: (&Path, &Path),
    dest_img: &Path,
    nopac: bool,
) -> Result<String, String> {
    if !cfg.tools.guest_kernel.is_file() {
        return Err(format!(
            "guest_kernel not found: {}",
            cfg.tools.guest_kernel.display()
        ));
    }
    if !cfg.tools.provision_initrd.is_file() {
        return Err(format!(
            "provision_initrd not found: {}",
            cfg.tools.provision_initrd.display()
        ));
    }

    let work_dir = cfg
        .state_dir
        .join(format!(".provision-work.{}", sys::current_pid()));
    storage::make_writable_and_remove_all(&work_dir);
    fs::create_dir_all(&work_dir)
        .map_err(|e| format!("failed to create {}: {e}", work_dir.display()))?;
    let _guard = TempDirGuard(work_dir.clone());

    let rdsk_raw = work_dir.join("rdsk.raw");
    let raw_bytes = unwrap_im4p_to_file(ramdisk_dmg, &rdsk_raw)?;
    eprintln!(
        "orchard(provision): unwrapped APFS ramdisk ({} MiB)",
        raw_bytes / (1024 * 1024)
    );

    let (systemos_aea, systemos_pem) = systemos;
    let systemos_dmg = decrypt_systemos_dmg(
        &cfg.tools.ipsw,
        systemos_aea,
        systemos_pem,
        &work_dir.join("systemos"),
    )?;
    eprintln!(
        "orchard(provision): decrypted SystemOS cryptex ({} MiB)",
        fs::metadata(&systemos_dmg.path)
            .map(|m| m.len())
            .unwrap_or(0)
            / MIB
    );

    let root_uuid = match &cfg.root_uuid {
        Some(u) => u.clone(),
        None => generate_random_uuid()?,
    };

    let prov = &cfg.provisioning;
    let image_mib = prov.image_size_mib + prov.store_image_mib + prov.scratch_mib;
    let tmp_img = work_dir.join("macos-ext.img");
    {
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_img)
            .map_err(|e| format!("failed to create {}: {e}", tmp_img.display()))?;
        f.set_len(image_mib * MIB)
            .map_err(|e| format!("failed to size {}: {e}", tmp_img.display()))?;
    }

    // Partition 1 keeps the first MiB for the GPT; partition 3 gives up the
    // backup GPT at the end of the file.
    let mut sg = Command::new(&cfg.tools.sgdisk);
    sg.args([
        "-o",
        "-n",
        &format!("1:2048:+{}M", prov.image_size_mib - 1),
        "-t",
        "1:af00",
        "-c",
        "1:macOS",
        "-u",
        &format!("1:{root_uuid}"),
        "-n",
        &format!("2:0:+{}M", prov.store_image_mib),
        "-t",
        "2:af00",
        "-c",
        "2:nixstore",
        "-n",
        "3:0:0",
        "-t",
        "3:af00",
        "-c",
        "3:scratch",
    ])
    .arg(&tmp_img)
    .stdin(Stdio::null())
    .stdout(Stdio::null());
    sys::configure_child_isolation(&mut sg, false);
    let sg_status = sg
        .status()
        .map_err(|e| format!("failed to run {}: {e}", cfg.tools.sgdisk))?;
    if !sg_status.success() {
        return Err(format!("sgdisk GPT partition creation failed with {sg_status}"));
    }

    let prov_log = work_dir.join("provision-vm.log");
    let ch_stderr_path = work_dir.join("provision-ch.stderr");
    let _ = File::create(&prov_log);
    let ch_stderr = File::create(&ch_stderr_path)
        .map_err(|e| format!("failed to create {}: {e}", ch_stderr_path.display()))?;
    let cmdline = format!(
        "console=ttyAMA0 rdinit=/init orchard.nopac={}",
        if nopac { 1 } else { 0 }
    );
    let disk_ro = format!("path={},image_type=raw,readonly=on", rdsk_raw.display());
    let disk_rw = format!("path={},image_type=raw,sparse=on", tmp_img.display());
    let disk_systemos = format!(
        "path={},image_type=raw,readonly=on",
        systemos_dmg.path.display()
    );

    let mut ch_cmd = Command::new(&cfg.tools.cloud_hypervisor);
    ch_cmd
        .args(["--seccomp", "true", "--kernel"])
        .arg(&cfg.tools.guest_kernel)
        .arg("--initramfs")
        .arg(&cfg.tools.provision_initrd)
        .args(["--cmdline", &cmdline])
        .args(["--cpus", "boot=4,nested=off,core_scheduling=off"])
        .args(["--memory", &format!("size={PROVISION_VM_MEMORY_MIB}M")])
        .args([
            "--disk",
            &disk_ro,
            "--disk",
            &disk_rw,
            "--disk",
            &disk_systemos,
        ])
        .args(["--serial", &format!("file={}", prov_log.display())])
        .args(["--console", "off"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(ch_stderr));

    let t0 = Instant::now();
    eprintln!(
        "orchard(provision): building thin HFS+ image ({} MiB, nopac={}, uuid={root_uuid}) via Cloud Hypervisor...",
        cfg.provisioning.image_size_mib, nopac
    );
    let mut vm = ManagedChild::spawn(ch_cmd, "cloud-hypervisor-provision")
        .map_err(|e| format!("failed to spawn cloud-hypervisor provision VM: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(PROVISION_VM_TIMEOUT_SECS);

    loop {
        if sys::shutdown_requested() {
            return Err("provisioning interrupted by shutdown signal".into());
        }
        match vm.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out ({PROVISION_VM_TIMEOUT_SECS}s) waiting for Cloud Hypervisor provision VM"
                    ));
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("failed waiting on provision VM: {e}")),
        }
    }
    drop(systemos_dmg);

    let log_txt = fs::read_to_string(&prov_log).unwrap_or_default();
    if !log_txt.contains("=== ORCHARD PROVISION OK ===") {
        let stderr_txt = fs::read_to_string(&ch_stderr_path).unwrap_or_default();
        let tail: Vec<&str> = log_txt.lines().rev().take(25).collect();
        let tail_str = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
        return Err(format!(
            "Cloud Hypervisor provision VM failed (missing completion marker)\nstderr:\n{}\nconsole:\n{}",
            stderr_txt.trim(),
            tail_str.trim()
        ));
    }

    let verified_uuid = storage::read_gpt_partition_uuid(&tmp_img)?;
    if verified_uuid != root_uuid {
        return Err(format!(
            "provisioned image GPT UUID mismatch: expected {root_uuid}, got {verified_uuid}"
        ));
    }

    let _ = fs::set_permissions(&tmp_img, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp_img, dest_img).map_err(|e| {
        format!(
            "failed to install provisioned image {} -> {}: {e}",
            tmp_img.display(),
            dest_img.display()
        )
    })?;

    eprintln!(
        "orchard(provision): built {} in {:.2}s (uuid={verified_uuid})",
        dest_img.display(),
        t0.elapsed().as_secs_f64()
    );
    Ok(verified_uuid)
}

/// Auto-provision `<state_dir>/base-disk.img` for `external-builder` mode when
/// `cfg.disk_image` is `None`. Idempotent via content fingerprint sidecar.
pub fn provision_disk_image(
    cfg: &Config,
    force: bool,
    progress: &mut dyn FnMut(&str, &str),
) -> Result<PathBuf, String> {
    let dest_img = cfg.resolved_disk_path();
    let lock_path = cfg.state_dir.join("provision.lock");
    let _lock = FileLock::lock_exclusive(&lock_path)
        .map_err(|e| format!("failed to lock {}: {e}", lock_path.display()))?;

    let source = resolve_ipsw_source(cfg)?;
    let nopac = host_needs_nopac(cfg.provisioning.nopac);
    let initrd_sig = format!(
        "{}:{}",
        cfg.tools.provision_initrd.display(),
        crate::config::file_stat_sig(&cfg.tools.provision_initrd)
    );
    let meta_path = PathBuf::from(format!("{}.provision-meta", dest_img.display()));
    let expected_meta = format!(
        "v4|src={}|initrd={}|size_mib={}|store_mib={}|scratch_mib={}|nopac={}|uuid={}",
        source.fingerprint_key(),
        initrd_sig,
        cfg.provisioning.image_size_mib,
        cfg.provisioning.store_image_mib,
        cfg.provisioning.scratch_mib,
        nopac,
        cfg.root_uuid.as_deref().unwrap_or("auto")
    );

    if !force && dest_img.is_file() {
        if let Ok(existing) = fs::read_to_string(&meta_path) {
            if existing.trim() == expected_meta && storage::read_gpt_partition_uuid(&dest_img).is_ok()
            {
                eprintln!(
                    "orchard(provision): disk image up to date ({})",
                    dest_img.display()
                );
                return Ok(dest_img);
            }
        }
    }

    let systemos_source = resolve_systemos_source(cfg, &source)?;
    let cache_dir = cfg.state_dir.join("cache");
    let (cached_aea, _) = systemos_cache_paths(&systemos_source, &cache_dir);
    let download_bytes = if force || !cached_aea.is_file() {
        SYSTEMOS_AEA_DOWNLOAD_BYTES
    } else {
        0
    };
    preflight_host_space(cfg, &dest_img, download_bytes)?;
    if let Err(e) = sys::probe_reflink(&cfg.state_dir) {
        eprintln!(
            "orchard(provision): WARN: FICLONE reflink unavailable on {} ({e}); every external build will sparse-copy the ~7 GiB base disk",
            cfg.state_dir.display()
        );
    }

    let ramdisk_dmg = ensure_ramdisk_cached(cfg, &source, force, progress)?;
    let (systemos_aea, systemos_pem) = ensure_systemos_cached(
        &cfg.tools.ipsw,
        &systemos_source,
        &cache_dir,
        force,
        progress,
    )?;
    progress(
        "building_image",
        "building thin macOS HFS+ image via Cloud Hypervisor",
    );
    build_hfs_image_via_ch(
        cfg,
        &ramdisk_dmg,
        (&systemos_aea, &systemos_pem),
        &dest_img,
        nopac,
    )?;
    let _ = fs::write(&meta_path, &expected_meta);
    let _ = fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o644));
    Ok(dest_img)
}

/// Full artifact fetch + optional auto-provisioning + initrd pre-build pipeline.
/// Shared by both `orchard daemon` (async bootstrap) and `orchard fetch` (sync CLI).
pub fn provision_all(
    cfg: &Config,
    force: bool,
    mut progress: impl FnMut(&str, &str),
) -> Result<(), String> {
    fs::create_dir_all(&cfg.state_dir)
        .map_err(|e| format!("failed to create {}: {e}", cfg.state_dir.display()))?;
    if let Some(log_dir) = cfg.console_log_file.parent() {
        let _ = fs::create_dir_all(log_dir);
    }
    fetch::ensure_ssh_keypair(cfg)?;

    // 1. Fetch/extract kernelCollection first (so apple-kc-kit's kit.json is available for step 2!)
    if cfg.kernel_collection.needs_fetch() || cfg.kernel_collection.sha256.is_some() {
        progress("fetching_kernel", "fetching KernelCollection");
        fetch::fetch_artifact(
            &cfg.kernel_collection,
            &cfg.resolved_kc_path(),
            &cfg.tools,
            force,
        )?;
    } else if !cfg.resolved_kc_path().is_file() {
        return Err(format!(
            "kernelCollection not found: {}",
            cfg.resolved_kc_path().display()
        ));
    }

    // 2. Fetch or auto-provision diskImage
    match &cfg.disk_image {
        Some(spec) => {
            if spec.needs_fetch() || spec.sha256.is_some() {
                progress("fetching_disk", "fetching macOS disk image");
                fetch::fetch_artifact(spec, &cfg.resolved_disk_path(), &cfg.tools, force)?;
            } else if !cfg.resolved_disk_path().is_file() {
                return Err(format!(
                    "diskImage not found: {}",
                    cfg.resolved_disk_path().display()
                ));
            }
        }
        None => {
            provision_disk_image(cfg, force, &mut progress)?;
        }
    }

    // 3. Validate root_uuid (or auto-detect GPT partition 1 GUID)
    let uuid = cfg.effective_root_uuid()?;
    eprintln!(
        "orchard(provision): artifacts ready (disk={}, kc={}, root_uuid={uuid})",
        cfg.resolved_disk_path().display(),
        cfg.resolved_kc_path().display()
    );

    // 4. Pre-build combined initrd & snapshot lock file while running as state_dir owner
    // so root `nix-daemon` external-build invocations never write inside state_dir.
    if cfg.mode == Mode::ExternalBuilder {
        let lock_path = external_builder::snapshot_lock_path(&cfg.external_builder.snapshot_dir);
        if let Err(e) = sys::ensure_readable_lock_file(&lock_path) {
            eprintln!(
                "orchard(provision): warning: failed to initialize {}: {e}",
                lock_path.display()
            );
        }
    }
    if cfg.resolved_disk_path().is_file()
        && cfg.resolved_kc_path().is_file()
        && cfg.tools.guest_base_initrd.is_file()
    {
        if let Err(e) = ch::prepare_combined_initrd(
            &cfg.tools.guest_base_initrd,
            &cfg.resolved_kc_path(),
            &cfg.initrd_cache_dir(),
        ) {
            eprintln!("orchard(provision): warning: failed to pre-build combined initrd: {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "orchard-prov-test-{}-{nanos}-{tag}",
            sys::current_pid()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parses_cpuinfo_paca_feature() {
        let altra = "processor\t: 0\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp ssbs\n";
        assert!(!cpuinfo_has_feature(altra, "paca"));

        let v83 = "processor\t: 0\nFeatures\t: fp asimd paca pacg lrcpc ilrcpc\n";
        assert!(cpuinfo_has_feature(v83, "paca"));

        // Must match whole token, not substring
        let fake = "Features\t: fp apaca\n";
        assert!(!cpuinfo_has_feature(fake, "paca"));
    }

    #[test]
    fn unwraps_im4p_der_wrapper_and_raw_apfs() {
        let dir = tmp_dir("im4p");
        let mut apfs = vec![0u8; 8192];
        apfs[32..36].copy_from_slice(b"NXSB");
        apfs[8191] = 0x5a;

        // Build exact ASN.1 DER IM4P wrapper matching Apple RestoreRamDisk format
        let mut body = Vec::new();
        body.extend_from_slice(&[0x16, 0x04]);
        body.extend_from_slice(b"IM4P");
        body.extend_from_slice(&[0x16, 0x04]);
        body.extend_from_slice(b"rdsk");
        body.extend_from_slice(&[0x16, 0x01, b'0']);
        body.extend_from_slice(&[0x04, 0x82]);
        body.extend_from_slice(&(apfs.len() as u16).to_be_bytes());
        body.extend_from_slice(&apfs);

        let mut im4p = Vec::new();
        im4p.extend_from_slice(&[0x30, 0x82]);
        im4p.extend_from_slice(&(body.len() as u16).to_be_bytes());
        im4p.extend_from_slice(&body);

        let src_im4p = dir.join("rdsk.dmg");
        let dst_im4p = dir.join("out1.raw");
        fs::write(&src_im4p, &im4p).unwrap();
        let n = unwrap_im4p_to_file(&src_im4p, &dst_im4p).unwrap();
        assert_eq!(n, 8192);
        assert_eq!(fs::read(&dst_im4p).unwrap(), apfs);

        // Raw APFS passthrough also works
        let src_raw = dir.join("already.raw");
        let dst_raw = dir.join("out2.raw");
        fs::write(&src_raw, &apfs).unwrap();
        let n2 = unwrap_im4p_to_file(&src_raw, &dst_raw).unwrap();
        assert_eq!(n2, 8192);
        assert_eq!(fs::read(&dst_raw).unwrap(), apfs);

        storage::make_writable_and_remove_all(&dir);
    }

    fn write_fake_ipsw(dir: &Path, body: &str) -> String {
        let script = dir.join("fake-ipsw.sh");
        let text = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"{}\"\n\
             out=\"\"; kind=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               case \"$1\" in\n\
                 -o) out=\"$2\"; shift 2; continue;;\n\
                 --fcs-key) kind=pem;;\n\
                 --dmg) kind=aea;;\n\
               esac\n\
               shift\n\
             done\n\
             {body}\n",
            dir.join("ipsw.argv").display()
        );
        fs::write(&script, text).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script.to_string_lossy().into_owned()
    }

    const FAKE_EXTRACT: &str = "d=\"$out/27.2__VirtualMac2,1\"; mkdir -p \"$d\"\n\
        if [ \"$kind\" = aea ]; then printf aea > \"$d/090-1.dmg.aea\"; else printf pem > \"$d/090-1.dmg.aea.pem\"; fi";

    #[test]
    fn systemos_cryptex_and_key_are_fetched_for_virtualmac_once() {
        let dir = tmp_dir("sysos-cache");
        let cache = dir.join("cache");
        let source = IpswSource::RemoteIpsw(
            "https://updates.cdn-apple.com/x/UniversalMac_27.2_26B123_Restore.ipsw".into(),
        );
        let ipsw = write_fake_ipsw(&dir, FAKE_EXTRACT);

        let (aea, pem) =
            ensure_systemos_cached(&ipsw, &source, &cache, false, &mut |_, _| {}).unwrap();
        assert_eq!(aea, cache.join("systemos-26B123.dmg.aea"));
        assert_eq!(pem, cache.join("systemos-26B123.pem"));
        assert_eq!(fs::read(&aea).unwrap(), b"aea");
        assert_eq!(fs::read(&pem).unwrap(), b"pem");
        assert_eq!(fs::metadata(&pem).unwrap().permissions().mode() & 0o077, 0);
        let argv = fs::read_to_string(dir.join("ipsw.argv")).unwrap();
        assert_eq!(argv.lines().count(), 2);
        assert!(argv.lines().all(|l| l.contains("--device VirtualMac2,1")));

        let failing = write_fake_ipsw(&dir, "exit 1");
        let again =
            ensure_systemos_cached(&failing, &source, &cache, false, &mut |_, _| {}).unwrap();
        assert_eq!(again, (aea, pem));
        assert_eq!(
            fs::read_to_string(dir.join("ipsw.argv"))
                .unwrap()
                .lines()
                .count(),
            2
        );

        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn failed_systemos_download_leaves_nothing_in_cache() {
        let dir = tmp_dir("sysos-fail");
        let cache = dir.join("cache");
        let source = IpswSource::RemoteIpsw(
            "https://updates.cdn-apple.com/x/UniversalMac_27.2_26B123_Restore.ipsw".into(),
        );
        let ipsw = write_fake_ipsw(&dir, &format!("{FAKE_EXTRACT}\nexit 1"));

        assert!(ensure_systemos_cached(&ipsw, &source, &cache, false, &mut |_, _| {}).is_err());
        let leftovers: Vec<_> = fs::read_dir(&cache)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");

        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn decrypted_systemos_dmg_is_apfs_checked_and_deleted_on_drop() {
        let dir = tmp_dir("sysos-decrypt");
        let ipsw = write_fake_ipsw(&dir, "printf '%032dNXSB' 0 > \"$out/systemos-26B123.dmg\"");
        let out_dir = dir.join("work").join("systemos");

        let dmg =
            decrypt_systemos_dmg(&ipsw, &dir.join("a.aea"), &dir.join("k.pem"), &out_dir).unwrap();
        assert!(dmg.path.starts_with(&out_dir));
        assert_eq!(&fs::read(&dmg.path).unwrap()[32..36], b"NXSB");
        drop(dmg);
        assert!(!out_dir.exists());

        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn decrypted_systemos_without_nxsb_is_rejected_and_deleted() {
        let dir = tmp_dir("sysos-bad");
        let ipsw = write_fake_ipsw(&dir, "printf '%036d' 0 > \"$out/systemos-26B123.dmg\"");
        let out_dir = dir.join("work").join("systemos");

        assert!(
            decrypt_systemos_dmg(&ipsw, &dir.join("a.aea"), &dir.join("k.pem"), &out_dir).is_err()
        );
        assert!(dir.join("ipsw.argv").is_file(), "ipsw must have run");
        assert!(!out_dir.exists());

        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn space_shortfall_counts_image_scratch_existing_image_and_download() {
        const GIB: u64 = 1024 * MIB;
        // need = 10 GiB image + 3 GiB scratch + 1 GiB existing = 14 GiB
        assert_eq!(space_shortfall_mib(14 * GIB, 10240, GIB, 0), None);
        assert_eq!(space_shortfall_mib(13 * GIB, 10240, GIB, 0), Some(1024));
        assert_eq!(space_shortfall_mib(14 * GIB - 1, 10240, GIB, 0), Some(1));
        assert_eq!(space_shortfall_mib(13 * GIB, 10240, 0, 0), None);
        // uncached cryptex: the 2.3 GiB .aea lands before the VM runs
        assert_eq!(
            space_shortfall_mib(14 * GIB, 10240, GIB, SYSTEMOS_AEA_DOWNLOAD_BYTES),
            Some(2356)
        );
    }

    #[test]
    fn ipsw_build_id_comes_from_restore_filename_or_safe_hash() {
        let kit = IpswSource::RemoteIpsw(
            "https://updates.cdn-apple.com/2026FallFCS/c9/UniversalMac_27.2_26B123_Restore.ipsw?x=1".into(),
        );
        assert_eq!(ipsw_build_id(&kit), "26B123");
        let local =
            IpswSource::LocalIpsw(PathBuf::from("/srv/UniversalMac_26.1_25B78_Restore.ipsw"));
        assert_eq!(ipsw_build_id(&local), "25B78");
        let odd = IpswSource::RemoteIpsw("https://mirror.example/Mac_27.2_.._Restore.ipsw".into());
        let id = ipsw_build_id(&odd);
        assert_eq!(id.len(), 16);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

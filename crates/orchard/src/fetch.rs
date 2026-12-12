//! Pure-Rust SHA-256, Nix SRI base64 normalization, `flock`-locked atomic
//! artifact fetcher, and SSH keypair bootstrapper.

use crate::config::{ArtifactSpec, Compression, Config, Mode, ToolPaths};
use crate::provision;
use crate::storage;
use crate::sys::{self, FileLock};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

// Pure-Rust FIPS 180-4 SHA-256 implementation (zero external crates / subprocesses)
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        to_hex(&self.finalize())
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 byte 0x{b:02x}")),
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

pub fn normalize_sha256(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed.strip_prefix("sha256-") {
        let bytes = base64_decode(b64)?;
        if bytes.len() != 32 {
            return Err(format!("SRI sha256 decoded to {} bytes (expected 32)", bytes.len()));
        }
        return Ok(to_hex(&bytes));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid sha256 digest '{raw}'"));
    }
    Ok(lower)
}

pub fn verify_sha256(path: &Path, expected: Option<&str>) -> Result<(), String> {
    let Some(exp) = expected else {
        return Ok(());
    };
    if exp.is_empty() {
        return Ok(());
    }
    let norm = normalize_sha256(exp)?;
    let actual = sha256_file(path)
        .map_err(|e| format!("failed to hash {}: {e}", path.display()))?;
    if actual != norm {
        return Err(format!(
            "SHA-256 mismatch for {}\n  expected: {}\n  actual  : {}",
            path.display(),
            norm,
            actual
        ));
    }
    eprintln!("orchard(fetch): SHA-256 verified ({actual})");
    Ok(())
}

fn detect_compression(spec: &ArtifactSpec, name_hint: &str) -> Compression {
    if spec.compression != Compression::Auto {
        return spec.compression;
    }
    let clean = name_hint.split('?').next().unwrap_or(name_hint);
    if clean.ends_with(".zst") || clean.ends_with(".zstd") {
        Compression::Zstd
    } else if clean.ends_with(".xz") {
        Compression::Xz
    } else if clean.ends_with(".gz") || clean.ends_with(".tgz") {
        Compression::Gzip
    } else if clean.ends_with(".bz2") {
        Compression::Bzip2
    } else {
        Compression::None
    }
}

/// Identify the compression of an on-disk file by its magic bytes.
/// Used where the file name carries no hint (e.g. `*.download.part`).
fn sniff_compression(path: &Path) -> Compression {
    let mut head = [0u8; 6];
    let n = File::open(path).and_then(|mut f| f.read(&mut head)).unwrap_or(0);
    let head = &head[..n];
    if head.starts_with(&[0x1f, 0x8b]) {
        Compression::Gzip
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Compression::Xz
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Compression::Zstd
    } else if head.starts_with(b"BZh") {
        Compression::Bzip2
    } else {
        Compression::None
    }
}

/// Absolute decompressor from `ToolPaths`; `None` for uncompressed input.
fn decompressor(comp: Compression, tools: &ToolPaths) -> Option<&str> {
    match comp {
        Compression::Zstd => Some(&tools.zstd),
        Compression::Xz => Some(&tools.xz),
        Compression::Gzip => Some(&tools.gzip),
        Compression::Bzip2 => Some(&tools.bzip2),
        Compression::None | Compression::Auto => None,
    }
}

/// `tar -xOf <src> <member>` with the decompressor pinned explicitly.
/// Without this, GNU tar auto-detects the format and execs e.g. `gzip` from
/// `$PATH`, which the systemd unit does not provide.
fn tar_extract_cmd(tools: &ToolPaths, comp: Compression, src: &Path, member: &str) -> Command {
    let mut cmd = Command::new(&tools.tar);
    if let Some(bin) = decompressor(comp, tools) {
        cmd.arg(format!("--use-compress-program={bin}"));
    }
    cmd.arg("-xOf").arg(src).arg(member);
    sys::configure_child_isolation(&mut cmd, false);
    cmd
}

fn unpack_to_dest(
    src: &Path,
    dest: &Path,
    name_hint: &str,
    spec: &ArtifactSpec,
    tools: &ToolPaths,
) -> Result<(), String> {
    let tmp_out = dest.with_extension(format!("tmp.{}", sys::current_pid()));
    let _ = fs::remove_file(&tmp_out);

    let res = (|| -> Result<(), String> {
        if let Some(member) = &spec.extract_member {
            eprintln!(
                "orchard(fetch): extracting '{}' from {} -> {}",
                member,
                src.display(),
                dest.display()
            );
            let out_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_out)
                .map_err(|e| format!("create {}: {e}", tmp_out.display()))?;
            let comp = match spec.compression {
                Compression::Auto => sniff_compression(src),
                explicit => explicit,
            };
            let status = tar_extract_cmd(tools, comp, src, member)
                .stdout(Stdio::from(out_file))
                .status()
                .map_err(|e| format!("failed to run {}: {e}", tools.tar))?;
            if !status.success() {
                return Err(format!("tar extraction failed with {status}"));
            }
            // Best-effort: if the tarball also contains a sibling `kit.json`
            // (e.g. `apple-kc-kit/kit.json` alongside `apple-kc-kit/kc-free.bin`),
            // extract it to `<dest>.kit.json` so auto-provisioning can read the
            // version-matched Apple IPSW URL without hardcoding it in nix-orchard.
            let kit_member = match member.rsplit_once('/') {
                Some((dir, _)) => format!("{dir}/kit.json"),
                None => "kit.json".to_string(),
            };
            if kit_member != *member {
                let kit_dest = dest.with_extension("kit.json");
                let kit_tmp = dest.with_extension(format!("kit.json.tmp.{}", sys::current_pid()));
                if let Ok(kf) = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&kit_tmp)
                {
                    let ok = tar_extract_cmd(tools, comp, src, &kit_member)
                        .stdout(Stdio::from(kf))
                        .stderr(Stdio::null())
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    if ok && fs::metadata(&kit_tmp).map(|m| m.len() > 2).unwrap_or(false) {
                        let _ = fs::set_permissions(&kit_tmp, fs::Permissions::from_mode(0o644));
                        let _ = fs::rename(&kit_tmp, &kit_dest);
                    } else {
                        let _ = fs::remove_file(&kit_tmp);
                    }
                }
            }
        } else {
            let comp = detect_compression(spec, name_hint);
            match decompressor(comp, tools) {
                None => {
                    storage::clone_disk_cow(src, &tmp_out)
                        .map_err(|e| format!("failed to copy {} -> {}: {e}", src.display(), tmp_out.display()))?;
                }
                Some(bin) => {
                    eprintln!("orchard(fetch): decompressing ({}) -> {}", comp.as_str(), dest.display());
                    let out_file = OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&tmp_out)
                        .map_err(|e| format!("create {}: {e}", tmp_out.display()))?;
                    let mut cmd = Command::new(bin);
                    cmd.arg("-dc").arg(src).stdout(Stdio::from(out_file));
                    sys::configure_child_isolation(&mut cmd, false);
                    let status = cmd
                        .status()
                        .map_err(|e| format!("failed to run {bin}: {e}"))?;
                    if !status.success() {
                        return Err(format!("{bin} decompression failed with {status}"));
                    }
                }
            }
        }
        fs::rename(&tmp_out, dest)
            .map_err(|e| format!("atomic rename {} -> {}: {e}", tmp_out.display(), dest.display()))
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_out);
    }
    res
}

pub fn fetch_artifact(
    spec: &ArtifactSpec,
    dest: &Path,
    tools: &ToolPaths,
    force: bool,
) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    let lock_path = Path::new(&format!("{}.lock", dest.display())).to_path_buf();
    let _lock = FileLock::lock_exclusive(&lock_path)
        .map_err(|e| format!("failed to lock {}: {e}", lock_path.display()))?;

    let meta_path = Path::new(&format!("{}.meta", dest.display())).to_path_buf();
    let src_label = spec
        .path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| spec.url.clone())
        .unwrap_or_default();
    let expected_meta = format!(
        "src={}|sha256={}|comp={}|member={}",
        src_label,
        spec.sha256.as_deref().unwrap_or(""),
        spec.compression.as_str(),
        spec.extract_member.as_deref().unwrap_or("")
    );

    if let Some(src_path) = &spec.path {
        if !src_path.is_file() {
            return Err(format!("local file not found: {}", src_path.display()));
        }
        let hint = src_path.to_string_lossy();
        if spec.extract_member.is_none()
            && detect_compression(spec, &hint) == Compression::None
            && src_path == dest
        {
            verify_sha256(src_path, spec.sha256.as_deref())?;
            return Ok(());
        }
        if !force && dest.is_file() {
            if let Ok(existing_meta) = fs::read_to_string(&meta_path) {
                if existing_meta == expected_meta {
                    let src_mtime = fs::metadata(src_path).map(|m| m.mtime()).unwrap_or(0);
                    let dst_mtime = fs::metadata(dest).map(|m| m.mtime()).unwrap_or(0);
                    if src_mtime <= dst_mtime {
                        eprintln!("orchard(fetch): using cached {}", dest.display());
                        return Ok(());
                    }
                }
            }
        }
        verify_sha256(src_path, spec.sha256.as_deref())?;
        unpack_to_dest(src_path, dest, &hint, spec, tools)?;
        let _ = fs::write(&meta_path, &expected_meta);
        return Ok(());
    }

    let url = spec
        .url
        .as_deref()
        .ok_or_else(|| "artifact has neither path nor url".to_string())?;

    if !force && dest.is_file() {
        if let Ok(existing_meta) = fs::read_to_string(&meta_path) {
            if existing_meta == expected_meta {
                eprintln!(
                    "orchard(fetch): using cached {} (matches URL/sha256 metadata)",
                    dest.display()
                );
                return Ok(());
            }
        }
    }

    // Fast path for file:// URLs without invoking curl
    if let Some(local_str) = url.strip_prefix("file://") {
        let local_path = Path::new(local_str);
        if !local_path.is_file() {
            return Err(format!("file:// source not found: {}", local_path.display()));
        }
        verify_sha256(local_path, spec.sha256.as_deref())?;
        unpack_to_dest(local_path, dest, url, spec, tools)?;
        let _ = fs::write(&meta_path, &expected_meta);
        eprintln!("orchard(fetch): ready -> {}", dest.display());
        return Ok(());
    }

    let part_file = Path::new(&format!("{}.download.part", dest.display())).to_path_buf();
    let mut cmd = Command::new(&tools.curl);
    cmd.args([
        "-fL",
        "--retry",
        "5",
        "--retry-delay",
        "3",
        "--connect-timeout",
        "30",
        "-C",
        "-",
        "-o",
    ])
    .arg(&part_file);

    let mut curl_cfg_stdin: Option<String> = None;
    if let Some(hdrs) = &spec.headers_file {
        let content = fs::read_to_string(hdrs)
            .map_err(|e| format!("failed to read headers_file {}: {e}", hdrs.display()))?;
        let mut cfg_buf = String::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let escaped = trimmed.replace('\\', "\\\\").replace('"', "\\\"");
            cfg_buf.push_str(&format!("header = \"{escaped}\"\n"));
        }
        if !cfg_buf.is_empty() {
            cmd.args(["-K", "-"]).stdin(Stdio::piped());
            curl_cfg_stdin = Some(cfg_buf);
        }
    }
    cmd.arg(url);
    sys::configure_child_isolation(&mut cmd, false);

    eprintln!("orchard(fetch): downloading {url} ...");
    let status = if let Some(cfg_data) = curl_cfg_stdin {
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to run {}: {e}", tools.curl))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(cfg_data.as_bytes())
                .map_err(|e| format!("failed to write curl config to stdin: {e}"))?;
        }
        child
            .wait()
            .map_err(|e| format!("failed to wait for {}: {e}", tools.curl))?
    } else {
        cmd.status()
            .map_err(|e| format!("failed to run {}: {e}", tools.curl))?
    };
    if !status.success() {
        return Err(format!("curl failed with {status} for {url}"));
    }

    if let Err(e) = verify_sha256(&part_file, spec.sha256.as_deref()) {
        // Remove corrupt partial download so subsequent retries start clean
        let _ = fs::remove_file(&part_file);
        return Err(e);
    }
    unpack_to_dest(&part_file, dest, url, spec, tools)?;
    let _ = fs::remove_file(&part_file);
    let _ = fs::write(&meta_path, &expected_meta);
    eprintln!("orchard(fetch): ready -> {}", dest.display());
    Ok(())
}

pub fn ensure_ssh_keypair(cfg: &Config) -> Result<(), String> {
    if cfg.mode != Mode::SshNg || cfg.ssh.private_key_file.is_some() || !cfg.ssh.auto_generate_key {
        return Ok(());
    }
    let ssh_dir = cfg.state_dir.join("ssh");
    let key_path = ssh_dir.join("id_ed25519");
    if key_path.is_file() {
        return Ok(());
    }
    fs::create_dir_all(&ssh_dir)
        .map_err(|e| format!("failed to create {}: {e}", ssh_dir.display()))?;
    let _ = fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700));
    let mut cmd = Command::new(&cfg.tools.ssh_keygen);
    cmd.args(["-t", "ed25519", "-N", "", "-C", "nix-orchard", "-f"])
        .arg(&key_path)
        .stdout(Stdio::null());
    sys::configure_child_isolation(&mut cmd, false);
    let status = cmd
        .status()
        .map_err(|e| format!("failed to run {}: {e}", cfg.tools.ssh_keygen))?;
    if !status.success() {
        return Err(format!("ssh-keygen failed with {status}"));
    }
    eprintln!(
        "orchard: generated SSH keypair at {}.pub",
        key_path.display()
    );
    Ok(())
}

pub fn fetch_all_artifacts(cfg: &Config, force: bool) -> Result<(), String> {
    provision::provision_all(cfg, force, |_, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_tools() -> ToolPaths {
        ToolPaths {
            cloud_hypervisor: "cloud-hypervisor".into(),
            passt: "passt".into(),
            qemu: "qemu-system-aarch64".into(),
            ssh: "ssh".into(),
            ssh_keygen: "ssh-keygen".into(),
            nix: "nix".into(),
            nix_store: "nix-store".into(),
            curl: "curl".into(),
            tar: "tar".into(),
            zstd: "zstd".into(),
            xz: "xz".into(),
            gzip: "gzip".into(),
            bzip2: "bzip2".into(),
            ipsw: "ipsw".into(),
            sgdisk: "sgdisk".into(),
            guest_kernel: PathBuf::new(),
            guest_base_initrd: PathBuf::new(),
            provision_initrd: PathBuf::new(),
        }
    }

    fn unique_test_dir(tag: &str) -> PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("orchard-{tag}-{}-{nanos}", sys::current_pid()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sniff_compression_detects_magic_bytes() {
        let dir = unique_test_dir("sniff");
        let cases: [(&[u8], Compression); 5] = [
            (&[0x1f, 0x8b, 0x08, 0x00], Compression::Gzip),
            (&[0xfd, b'7', b'z', b'X', b'Z', 0x00], Compression::Xz),
            (&[0x28, 0xb5, 0x2f, 0xfd, 0x00], Compression::Zstd),
            (b"BZh91AY", Compression::Bzip2),
            (b"plain tar bytes", Compression::None),
        ];
        for (i, (bytes, want)) in cases.iter().enumerate() {
            let f = dir.join(format!("f{i}"));
            fs::write(&f, bytes).unwrap();
            assert_eq!(sniff_compression(&f), *want, "case {i}");
        }
        assert_eq!(sniff_compression(&dir.join("missing")), Compression::None);
        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn extract_member_uses_configured_decompressor_not_path() {
        // Regression: `tar -xOf x.tar.gz` used to exec `gzip` from $PATH, which
        // is absent in the hardened systemd unit. The configured tool must be used,
        // and compression must be sniffed since the source is a `.download.part`.
        let dir = unique_test_dir("extract-member");
        let tree = dir.join("tree/apple-kc-kit");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("kc-free.bin"), b"kernel-collection-bytes").unwrap();
        fs::write(tree.join("kit.json"), b"{\"ipsw\":\"x\"}").unwrap();

        let src = dir.join("kc.bin.download.part");
        let ok = Command::new("tar")
            .arg("-czf")
            .arg(&src)
            .arg("-C")
            .arg(dir.join("tree"))
            .arg("apple-kc-kit")
            .status()
            .unwrap()
            .success();
        assert!(ok, "failed to build test tarball");

        let marker = dir.join("gzip.called");
        let fake_gzip = dir.join("fake-gzip.sh");
        fs::write(
            &fake_gzip,
            format!("#!/bin/sh\ntouch \"{}\"\nexec gzip \"$@\"\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&fake_gzip, fs::Permissions::from_mode(0o755)).unwrap();

        let tools = ToolPaths {
            gzip: fake_gzip.to_string_lossy().into_owned(),
            ..test_tools()
        };
        let spec = ArtifactSpec {
            path: None,
            url: None,
            sha256: None,
            compression: Compression::Auto,
            extract_member: Some("apple-kc-kit/kc-free.bin".into()),
            headers_file: None,
        };
        let dest = dir.join("kernel-collection.bin");
        unpack_to_dest(&src, &dest, "kc.bin.download.part", &spec, &tools).unwrap();

        assert_eq!(fs::read(&dest).unwrap(), b"kernel-collection-bytes");
        assert!(marker.exists(), "configured gzip was not used by tar");
        assert_eq!(
            fs::read(dest.with_extension("kit.json")).unwrap(),
            b"{\"ipsw\":\"x\"}"
        );
        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn normalizes_sri_and_hex_sha256() {
        // sha256("") in base64 = 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
        let sri = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        assert_eq!(
            normalize_sha256(sri).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            normalize_sha256("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
                .unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(normalize_sha256("not-a-hash").is_err());
    }

    #[test]
    fn fetch_artifact_file_url_verifies_sha256_and_caches() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "orchard-fetch-test-{}-{nanos}",
            sys::current_pid()
        ));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("payload.bin");
        let dest = dir.join("out.bin");
        fs::write(&src, b"hello-nix-orchard").unwrap();
        let digest = sha256_hex(b"hello-nix-orchard");

        let tools = test_tools();

        let spec = ArtifactSpec {
            path: None,
            url: Some(format!("file://{}", src.display())),
            sha256: Some(digest.clone()),
            compression: Compression::None,
            extract_member: None,
            headers_file: None,
        };
        fetch_artifact(&spec, &dest, &tools, false).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hello-nix-orchard");

        // Second call should hit metadata cache
        fetch_artifact(&spec, &dest, &tools, false).unwrap();

        // Wrong digest must fail
        let bad_spec = ArtifactSpec {
            sha256: Some("0".repeat(64)),
            ..spec
        };
        assert!(fetch_artifact(&bad_spec, &dest, &tools, true).is_err());

        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn fetch_artifact_unlinks_part_on_sha256_mismatch_and_uses_stdin_headers() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "orchard-fetch-part-{}-{nanos}",
            sys::current_pid()
        ));
        fs::create_dir_all(&dir).unwrap();

        let captured_argv = dir.join("curl.argv");
        let captured_stdin = dir.join("curl.stdin");
        let fake_curl = dir.join("fake-curl.sh");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" > \"{}\"\n\
             cat > \"{}\"\n\
             out=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"-o\" ]; then out=\"$2\"; shift 2; continue; fi\n\
               shift\n\
             done\n\
             printf 'corrupt-download-bytes' > \"$out\"\n",
            captured_argv.display(),
            captured_stdin.display()
        );
        fs::write(&fake_curl, script).unwrap();
        fs::set_permissions(&fake_curl, fs::Permissions::from_mode(0o755)).unwrap();

        let hdrs_file = dir.join("headers.txt");
        fs::write(&hdrs_file, "# comment\nAuthorization: Bearer super-secret-token\n").unwrap();

        let dest = dir.join("artifact.bin");
        let part_file = PathBuf::from(format!("{}.download.part", dest.display()));

        let tools = ToolPaths {
            curl: fake_curl.to_string_lossy().into_owned(),
            ..test_tools()
        };

        let spec = ArtifactSpec {
            path: None,
            url: Some("https://example.invalid/artifact.bin".into()),
            sha256: Some("0".repeat(64)),
            compression: Compression::None,
            extract_member: None,
            headers_file: Some(hdrs_file),
        };

        let err = fetch_artifact(&spec, &dest, &tools, true).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "unexpected error: {err}");
        // Corrupt .part file must have been deleted
        assert!(!part_file.exists(), "part_file must be deleted on sha256 mismatch");

        // Secret header must NOT appear in argv, MUST appear in stdin (-K -)
        let argv_txt = fs::read_to_string(&captured_argv).unwrap();
        let stdin_txt = fs::read_to_string(&captured_stdin).unwrap();
        assert!(!argv_txt.contains("super-secret-token"));
        assert!(argv_txt.contains("-K"));
        assert!(stdin_txt.contains("header = \"Authorization: Bearer super-secret-token\""));

        storage::make_writable_and_remove_all(&dir);
    }
}

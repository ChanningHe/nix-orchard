//! Native Cloud Hypervisor Unix-socket HTTP/1.1 client, zero-copy snapshot
//! view builder, and zero-subprocess multi-initramfs combiner.

use crate::config::file_stat_sig;
use crate::fetch::sha256_hex;
use crate::json::{self, JsonValue};
use crate::sys::{self, FileLock};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Send an HTTP/1.1 request to Cloud Hypervisor's REST API Unix socket.
/// Strictly honors `Content-Length` and `204 No Content` so keep-alive sockets never hang.
pub fn ch_api_request(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> io::Result<(u16, String)> {
    let mut stream = UnixStream::connect(api_sock)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n\r\n", b.len()));
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: Option<usize> = None;
    let mut status_code: u16 = 0;

    loop {
        if let Some(end) = header_end {
            if status_code == 204 || status_code == 304 {
                break;
            }
            if let Some(cl) = content_len {
                if raw.len().saturating_sub(end + 4) >= cl {
                    break;
                }
            }
        }
        let n = match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        raw.extend_from_slice(&buf[..n]);

        if header_end.is_none() {
            if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
                header_end = Some(pos);
                let hdr_text = String::from_utf8_lossy(&raw[..pos]);
                let mut lines = hdr_text.split("\r\n");
                if let Some(status_line) = lines.next() {
                    status_code = status_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                }
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().ok();
                        }
                    }
                }
            }
        }
    }

    let Some(end) = header_end else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete HTTP response from Cloud Hypervisor",
        ));
    };
    let body_start = end + 4;
    let body_bytes = if let Some(cl) = content_len {
        let body_end = (body_start + cl).min(raw.len());
        &raw[body_start..body_end]
    } else {
        &raw[body_start..]
    };
    Ok((status_code, String::from_utf8_lossy(body_bytes).into_owned()))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn vm_info_state(api_sock: &Path) -> Option<String> {
    if !api_sock.exists() {
        return None;
    }
    let (status, body) =
        ch_api_request(api_sock, "GET", "/api/v1/vm.info", None, Duration::from_millis(500)).ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let val = json::parse(&body).ok()?;
    val.get_str("state").map(String::from)
}

pub fn vm_pause(api_sock: &Path) -> io::Result<()> {
    let (status, body) = ch_api_request(
        api_sock,
        "PUT",
        "/api/v1/vm.pause",
        None,
        Duration::from_secs(10),
    )?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "vm.pause failed (HTTP {status}): {body}"
        )));
    }
    Ok(())
}

pub fn vm_snapshot(api_sock: &Path, dest_url: &str) -> io::Result<()> {
    let payload = JsonValue::object([("destination_url", JsonValue::from(dest_url))]);
    let body_str = payload.to_string_compact();
    let (status, body) = ch_api_request(
        api_sock,
        "PUT",
        "/api/v1/vm.snapshot",
        Some(&body_str),
        Duration::from_secs(120),
    )?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "vm.snapshot failed (HTTP {status}): {body}"
        )));
    }
    Ok(())
}

pub fn vm_shutdown(api_sock: &Path) -> io::Result<()> {
    let (status, body) = ch_api_request(
        api_sock,
        "PUT",
        "/api/v1/vm.shutdown",
        None,
        Duration::from_secs(5),
    )?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "vm.shutdown failed (HTTP {status}): {body}"
        )));
    }
    Ok(())
}

/// Create a zero-copy per-VM Cloud Hypervisor snapshot restore view:
/// symlinks `memory-ranges` and `state.json`, and rewrites `config.json`
/// with the per-VM CoW disk overlay, the per-build stream disk (the second
/// disk, required when given), `passt` vhost-user socket, and console log.
pub fn create_snap_view(
    snapshot_dir: &Path,
    view_dir: &Path,
    disk_overlay: &Path,
    stream_disk: Option<&Path>,
    passt_sock: &Path,
    console_log: &Path,
) -> io::Result<()> {
    fs::create_dir_all(view_dir)?;
    let vm_dir = snapshot_dir.join("vm");

    for name in ["memory-ranges", "state.json"] {
        let dst = view_dir.join(name);
        if dst.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&dst);
        }
        symlink(vm_dir.join(name), &dst)?;
    }

    let cfg_raw = fs::read_to_string(vm_dir.join("config.json"))?;
    let mut cfg = json::parse(&cfg_raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    let mut paths = vec![disk_overlay];
    paths.extend(stream_disk);
    let disks = cfg
        .get_mut("disks")
        .and_then(JsonValue::as_array_mut)
        .map(|d| d.as_mut_slice())
        .unwrap_or_default();
    if disks.len() < paths.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "snapshot config has {} disk(s), the restore needs {}",
                disks.len(),
                paths.len()
            ),
        ));
    }
    for (disk, path) in disks.iter_mut().zip(paths) {
        if let Some(d) = disk.as_object_mut() {
            d.insert(
                "path".to_string(),
                JsonValue::from(path.to_string_lossy().as_ref()),
            );
        }
    }
    if let Some(nets) = cfg.get_mut("net").and_then(JsonValue::as_array_mut) {
        if let Some(first) = nets.first_mut().and_then(JsonValue::as_object_mut) {
            if first.contains_key("vhost_socket") || first.get("vhost_user").and_then(JsonValue::as_bool) == Some(true) {
                first.insert(
                    "vhost_socket".to_string(),
                    JsonValue::from(passt_sock.to_string_lossy().as_ref()),
                );
            }
        }
    }
    if let Some(serial) = cfg.get_mut("serial").and_then(JsonValue::as_object_mut) {
        if serial.get("mode").and_then(JsonValue::as_str) == Some("File") {
            serial.insert(
                "file".to_string(),
                JsonValue::from(console_log.to_string_lossy().as_ref()),
            );
        }
    }

    fs::write(view_dir.join("config.json"), cfg.to_string_compact())?;
    Ok(())
}

fn combined_initrd_cache_path(
    base_initrd: &Path,
    kc_path: &Path,
    cache_dir: &Path,
) -> io::Result<PathBuf> {
    if !base_initrd.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("guest_base_initrd not found: {}", base_initrd.display()),
        ));
    }
    if !kc_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("kernel collection not found: {}", kc_path.display()),
        ));
    }

    let fp_input = format!(
        "v1|base={}:{}|kc={}:{}",
        base_initrd.display(),
        file_stat_sig(base_initrd),
        kc_path.display(),
        file_stat_sig(kc_path)
    );
    let fp = &sha256_hex(fp_input.as_bytes())[..16];
    Ok(cache_dir.join(format!("initrd-{fp}.cpio")))
}

fn write_combined_initrd_atomic(
    base_initrd: &Path,
    kc_path: &Path,
    out_path: &Path,
) -> io::Result<()> {
    let tmp_path = out_path.with_extension(format!("cpio.tmp.{}", sys::current_pid()));
    let res = (|| -> io::Result<()> {
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;

        let mut base_f = File::open(base_initrd)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut base_len: usize = 0;
        loop {
            let n = base_f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            base_len += n;
        }

        // Linux multi-initramfs requires 4-byte alignment between concatenated archives
        let pad = (4 - (base_len % 4)) % 4;
        if pad > 0 {
            out.write_all(&[0u8; 4][..pad])?;
        }

        sys::append_cpio_newc_file(&mut out, "lib/firmware/xnu/kc.bin", kc_path)?;
        out.flush()?;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644));
        fs::rename(&tmp_path, out_path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Build (or reuse from cache) a combined Linux multi-initramfs image by
/// concatenating `base_initrd` (padded to 4-byte boundary) + an uncompressed
/// `newc` cpio archive containing `lib/firmware/xnu/kc.bin`.
/// Zero `xz`/`gzip`/`cpio` subprocesses; takes ~10-20 ms on cold cache, 0 ms on hit.
pub fn prepare_combined_initrd(
    base_initrd: &Path,
    kc_path: &Path,
    cache_dir: &Path,
) -> io::Result<PathBuf> {
    let out_path = combined_initrd_cache_path(base_initrd, kc_path, cache_dir)?;
    if out_path.is_file() {
        return Ok(out_path);
    }

    fs::create_dir_all(cache_dir)?;
    let stem = out_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("initrd");
    let lock_path = cache_dir.join(format!(".{stem}.lock"));
    let _lock = FileLock::lock_exclusive(&lock_path)?;
    if out_path.is_file() {
        return Ok(out_path);
    }

    write_combined_initrd_atomic(base_initrd, kc_path, &out_path)?;
    Ok(out_path)
}

/// Check `cache_dir` strictly read-only for an existing combined initrd; on cache
/// miss, build a temporary combined initrd inside `fallback_dir` without ever
/// creating or modifying files in `cache_dir` (prevents `root` `nix-daemon` from
/// poisoning ownership inside `state_dir`).
pub fn prepare_combined_initrd_readonly(
    base_initrd: &Path,
    kc_path: &Path,
    cache_dir: &Path,
    fallback_dir: &Path,
) -> io::Result<PathBuf> {
    let cached = combined_initrd_cache_path(base_initrd, kc_path, cache_dir)?;
    if cached.is_file() {
        return Ok(cached);
    }
    fs::create_dir_all(fallback_dir)?;
    let fname = cached
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid initrd filename"))?;
    let fallback_path = fallback_dir.join(fname);
    if fallback_path.is_file() {
        return Ok(fallback_path);
    }
    write_combined_initrd_atomic(base_initrd, kc_path, &fallback_path)?;
    Ok(fallback_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "orchard-ch-test-{}-{}-{}",
            sys::current_pid(),
            nanos,
            tag
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ch_http_client_parses_content_length_without_hanging() {
        let dir = tmp_dir("http");
        let sock = dir.join("ch-api.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            // Serve vm.info keeping connection open to verify Content-Length termination
            let (mut conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = conn.read(&mut req_buf);
            let body = r#"{"state":"Running","config":{}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            conn.write_all(resp.as_bytes()).unwrap();
            conn.flush().unwrap();
            // Intentionally hold connection open briefly (simulating CH HTTP keep-alive)
            thread::sleep(Duration::from_millis(200));

            // Serve 204 No Content for vm.pause
            let (mut conn2, _) = listener.accept().unwrap();
            let _ = conn2.read(&mut req_buf);
            conn2
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .unwrap();
            conn2.flush().unwrap();
        });

        assert_eq!(vm_info_state(&sock).as_deref(), Some("Running"));
        vm_pause(&sock).unwrap();
        server.join().unwrap();
        crate::storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn snap_view_rewrites_disk_net_and_serial() {
        let dir = tmp_dir("snapview");
        let snap = dir.join("snap");
        fs::create_dir_all(snap.join("vm")).unwrap();
        fs::write(snap.join("vm/memory-ranges"), b"MEM").unwrap();
        fs::write(snap.join("vm/state.json"), b"{}").unwrap();
        fs::write(
            snap.join("vm/config.json"),
            r#"{"disks":[{"path":"/old.raw"},{"path":"/old-stream.raw"}],"net":[{"vhost_user":true,"vhost_socket":"/old.sock"}],"serial":{"mode":"File","file":"/old.log"}}"#,
        )
        .unwrap();

        let view = dir.join("view");
        create_snap_view(
            &snap,
            &view,
            Path::new("/new/disk.raw"),
            Some(Path::new("/new/stream.raw")),
            Path::new("/new/passt.sock"),
            Path::new("/new/console.log"),
        )
        .unwrap();

        let parsed = json::parse(&fs::read_to_string(view.join("config.json")).unwrap()).unwrap();
        let disks = parsed.get_array("disks").unwrap();
        assert_eq!(disks[0].get_str("path"), Some("/new/disk.raw"));
        assert_eq!(disks[1].get_str("path"), Some("/new/stream.raw"));
        assert_eq!(
            parsed.get_array("net").unwrap()[0].get_str("vhost_socket"),
            Some("/new/passt.sock")
        );
        assert_eq!(
            parsed.get("serial").unwrap().get_str("file"),
            Some("/new/console.log")
        );
        assert!(view.join("memory-ranges").symlink_metadata().unwrap().file_type().is_symlink());
        crate::storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn snap_view_refuses_a_snapshot_without_a_stream_disk() {
        let dir = tmp_dir("snapview1");
        let snap = dir.join("snap");
        fs::create_dir_all(snap.join("vm")).unwrap();
        fs::write(snap.join("vm/config.json"), r#"{"disks":[{"path":"/old.raw"}]}"#).unwrap();
        let res = create_snap_view(
            &snap,
            &dir.join("view"),
            Path::new("/new/disk.raw"),
            Some(Path::new("/new/stream.raw")),
            Path::new("/new/passt.sock"),
            Path::new("/new/console.log"),
        );
        assert!(res.is_err());
        crate::storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn combined_initrd_pads_and_appends_kc() {
        let dir = tmp_dir("initrd");
        let base = dir.join("base.cpio.gz");
        let kc = dir.join("kc.bin");
        let cache = dir.join("cache");
        // 5 bytes (not 4-byte aligned) to test padding
        fs::write(&base, b"GZIP!").unwrap();
        fs::write(&kc, b"KC_PAYLOAD_123").unwrap();

        let out1 = prepare_combined_initrd(&base, &kc, &cache).unwrap();
        let out2 = prepare_combined_initrd(&base, &kc, &cache).unwrap();
        assert_eq!(out1, out2);

        let data = fs::read(&out1).unwrap();
        assert_eq!(&data[0..5], b"GZIP!");
        assert_eq!(&data[5..8], &[0, 0, 0]);
        assert_eq!(&data[8..14], b"070701");
        assert!(data.windows(14).any(|w| w == b"KC_PAYLOAD_123"));
        crate::storage::make_writable_and_remove_all(&dir);
    }
}

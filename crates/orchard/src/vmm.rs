//! Managed VMM and helper subprocess wrappers (`passt`, `unfsd`, `cloud-hypervisor`,
//! `qemu`) with `PR_SET_PDEATHSIG` + process-group RAII teardown and XNU serial
//! console panic scanning.

use crate::ch;
use crate::config::{Config, NetMode, StorageMode};
use crate::storage;
use crate::sys;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static UCLAMP_WARNED: AtomicBool = AtomicBool::new(false);

fn warn_once_if_unclamped(pid: i32, label: &str) {
    let state = sys::uclamp_min_of(pid);
    if matches!(state, Ok(sys::UCLAMP_MAX)) || UCLAMP_WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    eprintln!(
        "orchard: WARN: uclamp.min not raised for {label} ({state:?}); the guest will run at the host's idle CPU frequency"
    );
}

/// Child process owning its own session/process group (`setsid`) and bound to
/// parent death (`PR_SET_PDEATHSIG = SIGKILL`). Terminates its entire process
/// group cleanly on `Drop`.
pub struct ManagedChild {
    child: Child,
    pgid: i32,
    label: String,
    exited: bool,
}

impl ManagedChild {
    pub fn spawn(mut cmd: Command, label: impl Into<String>) -> io::Result<Self> {
        let label = label.into();
        sys::configure_child_isolation(&mut cmd, true);
        // A kernel without uclamp must still run VMs (slower); the parent
        // reports it below, since pre_exec cannot log.
        unsafe {
            cmd.pre_exec(|| {
                let _ = sys::set_self_uclamp_min_max();
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        let pgid = child.id() as i32;
        warn_once_if_unclamped(pgid, &label);
        Ok(Self {
            child,
            pgid,
            label,
            exited: false,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.exited {
            return Ok(None);
        }
        match self.child.try_wait()? {
            Some(st) => {
                self.exited = true;
                Ok(Some(st))
            }
            None => Ok(None),
        }
    }

    pub fn is_alive(&mut self) -> bool {
        if self.exited {
            return false;
        }
        matches!(self.try_wait(), Ok(None))
    }

    pub fn terminate_graceful(&mut self, grace: Duration) {
        if self.exited {
            return;
        }
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            self.exited = true;
            return;
        }
        let _ = sys::kill_process_group(self.pgid, sys::SIGTERM);
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    self.exited = true;
                    return;
                }
                Ok(None) => thread::sleep(Duration::from_millis(25)),
                Err(_) => break,
            }
        }
        let _ = sys::kill_process_group(self.pgid, sys::SIGKILL);
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.exited = true;
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.terminate_graceful(Duration::from_secs(2));
    }
}

pub fn wait_for_unix_socket(
    sock_path: &Path,
    proc: &mut ManagedChild,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(meta) = fs::symlink_metadata(sock_path) {
            if meta.file_type().is_socket() {
                return Ok(());
            }
        }
        if let Ok(Some(st)) = proc.try_wait() {
            return Err(format!("{} exited early with {st}", proc.label()));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!(
        "timed out waiting for {} socket {}",
        proc.label(),
        sock_path.display()
    ))
}

pub fn wait_for_tcp_port(
    port: u16,
    proc: &mut ManagedChild,
    label: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    while Instant::now() < deadline {
        if let Ok(Some(st)) = proc.try_wait() {
            return Err(format!("{label} exited early with {st}"));
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("timed out waiting for {label} on 127.0.0.1:{port}"))
}

pub fn wait_for_ch_running(
    api_sock: &Path,
    ch_proc: &mut ManagedChild,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(st)) = ch_proc.try_wait() {
            return Err(format!("cloud-hypervisor exited early with {st}"));
        }
        if ch::vm_info_state(api_sock).as_deref() == Some("Running") {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("timed out waiting for Cloud Hypervisor VM to reach Running state".into())
}

/// Start unprivileged `unfs3` (`unfsd`) on loopback NFS/MOUNT ports.
pub fn start_unfsd(
    unfsd_bin: &str,
    exports_path: &Path,
    exports: &[PathBuf],
    nfs_port: u16,
    mount_port: u16,
    env: &[(&str, &Path)],
    debug: bool,
) -> Result<ManagedChild, String> {
    if let Some(parent) = exports_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut exp_text = String::new();
    for exp in exports {
        exp_text.push_str(&format!(
            "\"{}\" 127.0.0.1(rw,insecure,no_root_squash)\n",
            exp.display()
        ));
    }
    fs::write(exports_path, exp_text)
        .map_err(|e| format!("failed to write {}: {e}", exports_path.display()))?;

    let mut cmd = Command::new(unfsd_bin);
    cmd.args(["-u", "-d", "-e"])
        .arg(exports_path)
        .args([
            "-n",
            &nfs_port.to_string(),
            "-m",
            &mount_port.to_string(),
            "-t",
            "-p",
            "-s",
            "-l",
            "127.0.0.1",
        ])
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if debug { Stdio::inherit() } else { Stdio::null() });

    let mut proc = ManagedChild::spawn(cmd, "unfsd")
        .map_err(|e| format!("failed to start {unfsd_bin}: {e}"))?;
    wait_for_tcp_port(nfs_port, &mut proc, "unfsd(nfs)", Duration::from_secs(5))?;
    wait_for_tcp_port(mount_port, &mut proc, "unfsd(mount)", Duration::from_secs(5))?;
    Ok(proc)
}

/// Start `passt --vhost-user` with verified `passt-2026` flags for external-builder mode
/// (deterministic static IPv4 `10.77.0.2/24`, gw `10.77.0.1`, loopback mapping, control port forward).
///
/// `-i lo` names a template interface. Without one, as in a build's private
/// namespace that has only `lo`, passt enters local mode and replaces the `-a`
/// guest address with `169.254.2.1`, so inbound control connections never reach
/// a cold-booted guest.
pub fn start_passt_external(
    passt_bin: &str,
    sock_path: &Path,
    ctrl_port: u16,
    debug: bool,
) -> Result<ManagedChild, String> {
    let _ = fs::remove_file(sock_path);
    let mut cmd = Command::new(passt_bin);
    cmd.args(["--vhost-user", "-f", "-s"])
        .arg(sock_path)
        .args([
            "-4",
            "-i",
            "lo",
            "-a",
            "10.77.0.2",
            "-n",
            "24",
            "-g",
            "10.77.0.1",
            "--map-host-loopback",
            "10.77.0.1",
            "--no-dhcp",
            "--no-dhcpv6",
            "--no-ndp",
            "--no-ra",
            "-t",
            &format!("127.0.0.1/{ctrl_port}:7777"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if debug { Stdio::inherit() } else { Stdio::null() });
    if !debug {
        cmd.arg("-q");
    }

    let mut proc = ManagedChild::spawn(cmd, "passt")
        .map_err(|e| format!("failed to start {passt_bin}: {e}"))?;
    wait_for_unix_socket(sock_path, &mut proc, Duration::from_secs(5))?;
    Ok(proc)
}

/// Convert QEMU-style (`tcp:127.0.0.1:5900-:5900`) or native passt port-forward specs.
pub fn parse_passt_forward(spec: &str) -> (&'static str, String) {
    if let Some(rest) = spec.strip_prefix("tcp:") {
        if let Some((left, right)) = rest.split_once('-') {
            let gport = right.rsplit(':').next().unwrap_or(right);
            if let Some((bind, hport)) = left.rsplit_once(':') {
                if !bind.is_empty() {
                    return ("-t", format!("{bind}/{hport}:{gport}"));
                }
                return ("-t", format!("{hport}:{gport}"));
            }
        }
    } else if let Some(rest) = spec.strip_prefix("udp:") {
        if let Some((left, right)) = rest.split_once('-') {
            let gport = right.rsplit(':').next().unwrap_or(right);
            if let Some((bind, hport)) = left.rsplit_once(':') {
                if !bind.is_empty() {
                    return ("-u", format!("{bind}/{hport}:{gport}"));
                }
                return ("-u", format!("{hport}:{gport}"));
            }
        }
    }
    ("-t", spec.to_string())
}

/// Start `passt --vhost-user` for `ssh-ng` mode.
pub fn start_passt_ssh(
    passt_bin: &str,
    sock_path: &Path,
    ssh_bind: &str,
    ssh_port: u16,
    extra_forwards: &[String],
    debug: bool,
) -> Result<ManagedChild, String> {
    let _ = fs::remove_file(sock_path);
    let mut cmd = Command::new(passt_bin);
    cmd.args(["--vhost-user", "-f", "-s"])
        .arg(sock_path)
        .args(["-t", &format!("{ssh_bind}/{ssh_port}:22")]);
    if !debug {
        cmd.arg("-q");
    }
    for fwd in extra_forwards {
        if fwd.is_empty() {
            continue;
        }
        let (flag, arg) = parse_passt_forward(fwd);
        cmd.args([flag, &arg]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if debug { Stdio::inherit() } else { Stdio::null() });

    let mut proc = ManagedChild::spawn(cmd, "passt")
        .map_err(|e| format!("failed to start {passt_bin}: {e}"))?;
    wait_for_unix_socket(sock_path, &mut proc, Duration::from_secs(5))?;
    Ok(proc)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn build_guest_cmdline(cfg: &Config, quiet_console: bool) -> Result<String, String> {
    let root_uuid = cfg.effective_root_uuid()?;
    let cma_arg = cfg.resources.cma_kernel_arg();
    let quiet_flag = if quiet_console { 1 } else { 0 };
    let bootargs_param =
        if cfg.resources.boot_args.contains('+') || cfg.resources.boot_args.contains('"') {
            format!(
                "orchard.bootargs_b64={}",
                base64_encode(cfg.resources.boot_args.as_bytes())
            )
        } else {
            let bootargs_encoded = cfg
                .resources
                .boot_args
                .split_whitespace()
                .collect::<Vec<_>>()
                .join("+");
            format!("orchard.bootargs={bootargs_encoded}")
        };
    let log_part = if quiet_console {
        "quiet loglevel=4"
    } else {
        "loglevel=7"
    };
    // Pass orchard.* parameters on kernel cmdline matching image/mk-guest-initrd.nix
    Ok(format!(
        "console=ttyAMA0 {cma_arg} ipv6.disable=1 rdinit=/init {log_part} orchard.fki_mb={} orchard.xnu_mb={} orchard.xnu_cpus={} orchard.root_uuid={} orchard.quiet={} {bootargs_param}",
        cfg.resources.fki_reserve_mib,
        cfg.resources.xnu_ram_mib,
        cfg.resources.cpus,
        root_uuid,
        quiet_flag,
    ))
}

pub struct ChColdParams<'a> {
    pub api_sock: &'a Path,
    pub initrd_path: &'a Path,
    pub disk_path: &'a Path,
    pub disk_is_qcow2: bool,
    pub extra_store_disk: Option<&'a Path>,
    pub passt_sock: Option<&'a Path>,
    pub tap_iface: Option<&'a str>,
    pub console_log: &'a Path,
    pub quiet_console: bool,
    pub debug: bool,
}

pub fn start_cloud_hypervisor_cold(
    cfg: &Config,
    params: &ChColdParams<'_>,
) -> Result<ManagedChild, String> {
    let _ = fs::remove_file(params.api_sock);
    if let Some(parent) = params.console_log.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = OpenOptions::new()
        .create(true)
        .append(true)
        .open(params.console_log);

    let disk_spec = if params.disk_is_qcow2 {
        format!(
            "path={},image_type=qcow2,backing_files=on,num_queues=4",
            params.disk_path.display()
        )
    } else {
        format!(
            "path={},image_type=raw,sparse=on,num_queues=4",
            params.disk_path.display()
        )
    };

    let mem_spec = if params.passt_sock.is_some() {
        format!("size={}M,shared=on", cfg.resources.vm_memory_mib)
    } else {
        format!("size={}M", cfg.resources.vm_memory_mib)
    };

    let cmdline = build_guest_cmdline(cfg, params.quiet_console)?;

    let mut cmd = Command::new(&cfg.tools.cloud_hypervisor);
    cmd.args([
        "--api-socket",
        &format!("path={}", params.api_sock.display()),
        "--seccomp",
        "true",
        "--kernel",
    ])
    .arg(&cfg.tools.guest_kernel)
    .arg("--initramfs")
    .arg(params.initrd_path)
    .args([
        "--cmdline",
        &cmdline,
        "--cpus",
        &format!("boot={},nested=off,core_scheduling=off", cfg.resources.vm_vcpus),
        "--memory",
        &mem_spec,
        "--disk",
        &disk_spec,
    ]);

    if let Some(extra) = params.extra_store_disk {
        cmd.args([
            "--disk",
            &format!("path={},image_type=raw,sparse=on,num_queues=4", extra.display()),
        ]);
    }

    if let Some(psock) = params.passt_sock {
        cmd.args([
            "--net",
            &format!("vhost_user=on,socket={},num_queues=2", psock.display()),
        ]);
    } else if let Some(tap) = params.tap_iface {
        cmd.args(["--net", &format!("tap={tap},num_queues=2")]);
    }

    cmd.args([
        "--serial",
        &format!("file={}", params.console_log.display()),
        "--console",
        "off",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(if params.debug {
        Stdio::inherit()
    } else {
        Stdio::null()
    });

    ManagedChild::spawn(cmd, "cloud-hypervisor")
        .map_err(|e| format!("failed to start {}: {e}", cfg.tools.cloud_hypervisor))
}

/// Start Cloud Hypervisor restoring from `source_dir`, automatically falling
/// back from `ondemand` to `copy` if `ondemand` fails immediately.
pub fn start_cloud_hypervisor_restore(
    cfg: &Config,
    api_sock: &Path,
    source_dir: &Path,
    restore_mode: &str,
    debug: bool,
) -> Result<(ManagedChild, String), String> {
    let spawn_once = |mode: &str| -> Result<ManagedChild, String> {
        let _ = fs::remove_file(api_sock);
        let mut cmd = Command::new(&cfg.tools.cloud_hypervisor);
        cmd.args([
            "--api-socket",
            &format!("path={}", api_sock.display()),
            "--seccomp",
            "true",
            "--restore",
            &format!(
                "source_url=file://{},memory_restore_mode={},resume=true",
                source_dir.display(),
                mode
            ),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if debug {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
        ManagedChild::spawn(cmd, "cloud-hypervisor(restore)")
            .map_err(|e| format!("failed to start {} restore: {e}", cfg.tools.cloud_hypervisor))
    };

    let mut proc = spawn_once(restore_mode)?;
    if restore_mode == "ondemand" {
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if !proc.is_alive() {
                eprintln!("orchard(ch): ondemand restore unavailable; retrying with memory_restore_mode=copy");
                let proc2 = spawn_once("copy")?;
                return Ok((proc2, "copy".to_string()));
            }
            if ch::vm_info_state(api_sock).as_deref() == Some("Running") {
                return Ok((proc, restore_mode.to_string()));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    Ok((proc, restore_mode.to_string()))
}

/// Launch headless QEMU KVM fallback VM (used when `backend = "qemu"` in `ssh-ng` mode).
pub fn start_qemu_cold(
    cfg: &Config,
    initrd_path: &Path,
    ssh_bind: &str,
    ssh_port: u16,
    console_log: &Path,
) -> Result<ManagedChild, String> {
    let base_disk = cfg.resolved_disk_path();
    let (active_disk, disk_fmt) = if cfg.storage.mode == StorageMode::Overlay {
        let overlay = cfg.state_dir.join("disk-overlay.qcow2");
        if !overlay.is_file() {
            storage::create_qcow2_v3_overlay(&base_disk, &overlay)
                .map_err(|e| format!("failed to create qcow2 overlay: {e}"))?;
        }
        (overlay, "qcow2")
    } else if storage::is_qcow2(&base_disk) {
        (base_disk, "qcow2")
    } else {
        (base_disk, "raw")
    };

    let cmdline = build_guest_cmdline(cfg, false)?;

    let mut cmd = Command::new(&cfg.tools.qemu);
    cmd.args([
        "-nodefaults",
        "-no-user-config",
        "-M",
        "virt,gic-version=host",
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        &cfg.resources.vm_vcpus.to_string(),
        "-m",
        &cfg.resources.vm_memory_mib.to_string(),
        "-display",
        "none",
        "-serial",
        &format!("file:{}", console_log.display()),
        "-monitor",
        "none",
        "-kernel",
    ])
    .arg(&cfg.tools.guest_kernel)
    .arg("-initrd")
    .arg(initrd_path)
    .args([
        "-drive",
        &format!(
            "file={},format={},if=virtio,cache={},aio=threads",
            active_disk.display(),
            disk_fmt,
            cfg.storage.cache_mode
        ),
    ]);

    if cfg.storage.extra_store_disk_gib > 0 {
        let store_disk = cfg.state_dir.join("nix-store.raw");
        storage::ensure_sparse_disk(&store_disk, cfg.storage.extra_store_disk_gib)
            .map_err(|e| format!("failed to create extra store disk: {e}"))?;
        cmd.args([
            "-drive",
            &format!(
                "file={},format=raw,if=virtio,cache={}",
                store_disk.display(),
                cfg.storage.cache_mode
            ),
        ]);
    }

    match cfg.networking.mode {
        NetMode::User => {
            let mut netdev = format!("user,id=net0,hostfwd=tcp:{ssh_bind}:{ssh_port}-:22");
            for fwd in &cfg.networking.extra_host_forwards {
                if !fwd.is_empty() {
                    netdev.push_str(",hostfwd=");
                    netdev.push_str(fwd);
                }
            }
            cmd.args(["-netdev", &netdev, "-device", "virtio-net-pci,netdev=net0"]);
        }
        NetMode::Tap => {
            cmd.args([
                "-netdev",
                &format!(
                    "tap,id=net0,ifname={},script=no,downscript=no",
                    cfg.networking.tap_interface
                ),
                "-device",
                "virtio-net-pci,netdev=net0",
            ]);
        }
    }

    cmd.args(["-append", &cmdline])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());

    ManagedChild::spawn(cmd, "qemu")
        .map_err(|e| format!("failed to start {}: {e}", cfg.tools.qemu))
}

/// Tail the last 64 KiB of `console_log` and extract any XNU / Linux kernel panic lines.
pub fn scan_console_panic(console_log: &Path) -> Option<Vec<String>> {
    let mut f = File::open(console_log).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(64 * 1024);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);

    let lines: Vec<&str> = text.lines().collect();
    let idx = lines.iter().position(|line| {
        line.contains("panic(")
            || line.contains("Panic(cpu")
            || line.contains("Debugger called:")
            || line.contains("Kernel panic - not syncing")
    })?;

    let begin = idx.saturating_sub(2);
    let end = (idx + 24).min(lines.len());
    Some(lines[begin..end].iter().map(|s| (*s).to_string()).collect())
}

/// Write the last `max_lines` of `console_log` to stderr for debugging.
pub fn dump_console_tail(console_log: &Path, max_lines: usize) {
    let Ok(raw) = fs::read(console_log) else {
        return;
    };
    let text = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let mut stderr = io::stderr();
    let _ = writeln!(stderr, "=== GUEST CONSOLE TAIL ({}) ===", console_log.display());
    for l in &lines[start..] {
        let _ = writeln!(stderr, "{l}");
    }
    let _ = stderr.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_qemu_and_passt_forwards() {
        assert_eq!(
            parse_passt_forward("tcp:127.0.0.1:5900-:5900"),
            ("-t", "127.0.0.1/5900:5900".to_string())
        );
        assert_eq!(
            parse_passt_forward("udp::5353-:5353"),
            ("-u", "5353:5353".to_string())
        );
        assert_eq!(
            parse_passt_forward("127.0.0.1/8080:80"),
            ("-t", "127.0.0.1/8080:80".to_string())
        );
    }

    #[test]
    fn detects_xnu_panic_in_console_log() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("orchard-vmm-test-{nanos}.log"));
        fs::write(
            &path,
            "normal boot line 1\nnormal boot line 2\npanic(cpu 0 caller 0xfffffe00): kernel trap\nBacktrace: 0x1234\n",
        )
        .unwrap();
        let found = scan_console_panic(&path).unwrap();
        assert!(found.iter().any(|l| l.contains("panic(cpu 0")));
        assert!(found.iter().any(|l| l.contains("Backtrace")));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn builds_cmdline_matching_guest_initrd_contract() {
        let cfg = Config::from_json_str(
            r#"{
              "version": 1,
              "mode": "external-builder",
              "backend": "cloud-hypervisor",
              "disk_image": "/tmp/macos.img",
              "kernel_collection": "/tmp/kc.bin",
              "root_uuid": "11111111-2222-3333-4444-555555555555",
              "resources": {
                "cpus": 4,
                "vm_vcpus": 6,
                "vm_memory_mib": 8448,
                "cma_mib": 4608,
                "fki_reserve_mib": 4096,
                "xnu_ram_mib": 3584,
                "boot_args": "amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050"
              }
            }"#,
        )
        .unwrap();

        let quiet_cmd = build_guest_cmdline(&cfg, true).unwrap();
        assert_eq!(
            quiet_cmd,
            "console=ttyAMA0 cma=4608M@4G ipv6.disable=1 rdinit=/init quiet loglevel=4 orchard.fki_mb=4096 orchard.xnu_mb=3584 orchard.xnu_cpus=4 orchard.root_uuid=11111111-2222-3333-4444-555555555555 orchard.quiet=1 orchard.bootargs=amfi_get_out_of_my_way=1+cs_enforcement_disable=1+lp-sip0=2050"
        );

        let debug_cmd = build_guest_cmdline(&cfg, false).unwrap();
        assert!(debug_cmd.contains("loglevel=7"));
        assert!(!debug_cmd.contains(" quiet "));
        assert!(debug_cmd.contains("orchard.quiet=0"));
        assert!(debug_cmd.contains("orchard.fki_mb=4096"));
        assert!(debug_cmd.contains("orchard.xnu_mb=3584"));
        assert!(debug_cmd.contains("orchard.xnu_cpus=4"));
        assert!(debug_cmd.contains(
            "orchard.bootargs=amfi_get_out_of_my_way=1+cs_enforcement_disable=1+lp-sip0=2050"
        ));

        // boot_args containing '+' or '"' must fall back to orchard.bootargs_b64=
        let mut cfg_special = cfg;
        cfg_special.resources.boot_args = r#"a+b "quoted""#.to_string();
        let b64_cmd = build_guest_cmdline(&cfg_special, true).unwrap();
        assert!(b64_cmd.contains("orchard.bootargs_b64="));
        assert!(!b64_cmd.contains("orchard.bootargs="));
    }

    #[test]
    fn managed_child_runs_with_max_uclamp_min() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 60"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = ManagedChild::spawn(cmd, "test-uclamp").unwrap();
        let pid = child.pid() as i32;
        assert_eq!(sys::uclamp_min_of(pid).unwrap(), sys::UCLAMP_MAX);
    }

    #[test]
    fn managed_child_kills_process_group_on_drop() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 60"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = ManagedChild::spawn(cmd, "test-sleep").unwrap();
        let pid = child.pid() as i32;
        assert!(sys::process_alive(pid));
        drop(child);
        thread::sleep(Duration::from_millis(50));
        assert!(!sys::process_alive(pid));
    }
}

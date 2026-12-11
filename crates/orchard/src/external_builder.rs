//! Nix 2.32+ `external-builders` v1 implementation and warm snapshot capture.
//!
//! Supports both the framed guest control protocol (magic `0x01` with live
//! pushed `LOG`/`STAGE`/`DONE` frames and zero NFS polling) and legacy text
//! protocol (`PING`/`WARM`/`RUN` + `build.log` tailing).

use crate::ch;
use crate::config::Config;
use crate::json::{self, JsonValue};
use crate::prewarm::{self, PrewarmMeta};
use crate::rpc;
use crate::storage;
use crate::sys::{self, FileLock};
use crate::vmm::{self, ChColdParams, ManagedChild};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const FRAME_MAGIC: u8 = 0x01;
pub const FRAME_OK: u8 = 0x10;
pub const FRAME_STAGE: u8 = 0x11;
pub const FRAME_LOG: u8 = 0x12;
pub const FRAME_DONE: u8 = 0x13;
pub const FRAME_ERR: u8 = 0x14;
pub const FRAME_PONG: u8 = 0x15;

/// unfsd NFS and MOUNT ports. A build binds them inside its private network
/// namespace, so they never collide with another build. The warm snapshot's guest
/// keeps an NFS mount of these ports, so capture must serve them too.
const NFS_PORT: u16 = 20490;
const MOUNT_PORT: u16 = 20491;
/// Port passt forwards to the guest control agent, inside the build's namespace.
const CTRL_PORT: u16 = 17777;

#[derive(Debug, Clone)]
pub struct BuildRequest {
    pub builder: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub outputs: BTreeMap<String, String>,
    pub input_paths: Vec<String>,
    pub store_dir: String,
    pub real_store_dir: String,
    pub tmp_dir_in_sandbox: String,
    pub top_tmp_dir: String,
}

impl BuildRequest {
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let root = json::parse(raw).map_err(|e| format!("invalid build.json: {e}"))?;
        let version = root.get_u32("version");
        if version != Some(1) {
            return Err(format!("unsupported build request version: {version:?}"));
        }
        let system = root.get_str("system");
        if system != Some("aarch64-darwin") {
            return Err(format!(
                "unsupported system: {system:?} (expected aarch64-darwin)"
            ));
        }

        let req_str = |k: &str| -> Result<String, String> {
            root.get_str(k)
                .map(String::from)
                .ok_or_else(|| format!("missing required string field '{k}' in build request"))
        };

        let builder = req_str("builder")?;
        let store_dir = req_str("storeDir")?;
        let real_store_dir = req_str("realStoreDir")?;
        let _tmp_dir = req_str("tmpDir")?;
        let tmp_dir_in_sandbox = root
            .get_str("tmpDirInSandbox")
            .unwrap_or("/build")
            .to_string();
        let top_tmp_dir = req_str("topTmpDir")?;

        let args_arr = root
            .get_array("args")
            .ok_or_else(|| "missing required array field 'args' in build request".to_string())?;
        let mut args = Vec::with_capacity(args_arr.len());
        for item in args_arr {
            let s = item
                .as_str()
                .ok_or_else(|| "non-string element in 'args'".to_string())?;
            args.push(s.to_string());
        }

        let input_paths = root
            .get_array("inputPaths")
            .ok_or_else(|| {
                "missing required array field 'inputPaths' in build request".to_string()
            })?
            .iter()
            .filter_map(|p| p.as_str().map(String::from))
            .collect();

        let env_obj = root
            .get_object("env")
            .ok_or_else(|| "missing required object field 'env' in build request".to_string())?;
        let mut env = BTreeMap::new();
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                env.insert(k.clone(), s.to_string());
            }
        }

        let out_obj = root
            .get_object("outputs")
            .ok_or_else(|| "missing required object field 'outputs' in build request".to_string())?;
        let mut outputs = BTreeMap::new();
        for (k, v) in out_obj {
            if let Some(s) = v.as_str() {
                outputs.insert(k.clone(), s.to_string());
            }
        }

        Ok(BuildRequest {
            builder,
            args,
            env,
            outputs,
            input_paths,
            store_dir,
            real_store_dir,
            tmp_dir_in_sandbox,
            top_tmp_dir,
        })
    }
}

pub fn sh_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub fn generate_run_script(req: &BuildRequest, xnu_cpus: u32) -> String {
    let mut env = req.env.clone();
    let cores = env
        .get("NIX_BUILD_CORES")
        .and_then(|s| s.parse::<u32>().ok())
        .map(|c| if c == 0 || c > xnu_cpus { xnu_cpus } else { c })
        .unwrap_or(xnu_cpus);
    env.insert("NIX_BUILD_CORES".to_string(), cores.to_string());
    env.entry("OBJC_DISABLE_INITIALIZE_FORK_SAFETY".to_string())
        .or_insert_with(|| "YES".to_string());
    env.entry("_NIX_TEST_NO_SANDBOX".to_string())
        .or_insert_with(|| "1".to_string());
    env.entry("HOME".to_string())
        .or_insert_with(|| "/homeless-shelter".to_string());
    // Response files cost each cc/ld call a mktemp and an rm fork+exec, which
    // the guest pays at ~10 ms apiece (~9.5 s of a GNU hello build). The trade
    // is a 1 MiB ARG_MAX on command lines; a derivation can opt back in.
    for var in ["NIX_CC_USE_RESPONSE_FILE", "NIX_LD_USE_RESPONSE_FILE"] {
        env.entry(var.to_string())
            .or_insert_with(|| "0".to_string());
    }

    let build_dir = if req.tmp_dir_in_sandbox.is_empty() {
        "/build"
    } else {
        req.tmp_dir_in_sandbox.as_str()
    };

    let mut lines = Vec::with_capacity(env.len() + 6);
    lines.push("#!/bin/sh".to_string());
    lines.push("set -e".to_string());
    lines.push(format!("mkdir -p {}", sh_quote(build_dir)));
    lines.push(format!("cd {}", sh_quote(build_dir)));
    lines.push("exec /usr/bin/env -i \\".to_string());
    for (k, v) in &env {
        lines.push(format!("  {} \\", sh_quote(&format!("{k}={v}"))));
    }
    let mut cmd_parts = Vec::with_capacity(1 + req.args.len());
    cmd_parts.push(sh_quote(&req.builder));
    for arg in &req.args {
        cmd_parts.push(sh_quote(arg));
    }
    lines.push(format!("  {}", cmd_parts.join(" ")));
    lines.join("\n") + "\n"
}

pub fn cleanup_partial_outputs(req: &BuildRequest) {
    let store_prefix = format!("{}/", req.store_dir.trim_end_matches('/'));
    let real_store = Path::new(req.real_store_dir.trim_end_matches('/'));
    for out_path in req.outputs.values() {
        let Some(name) = out_path.strip_prefix(&store_prefix) else {
            continue;
        };
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            continue;
        }
        storage::make_writable_and_remove_all(&real_store.join(name));
    }
}

#[derive(Debug, Clone)]
pub struct SnapshotMeta {
    pub fingerprint: String,
    pub created_epoch: u64,
    pub prewarm: Option<PrewarmMeta>,
}

fn snapshot_meta_json(fp: &str, epoch: u64, prewarm: &PrewarmMeta) -> JsonValue {
    JsonValue::object([
        ("version", JsonValue::from(3)),
        ("fingerprint", JsonValue::from(fp)),
        ("created_epoch", JsonValue::from(epoch)),
        ("prewarm", prewarm.to_json()),
    ])
}

/// Handles the capture guest holds, as "dev ino gen path" lines recorded by
/// the capture unfsd. A build's fresh unfsd preloads them: resolving a handle
/// it has never seen otherwise searches the whole host file system.
const FH_PRELOAD_FILE: &str = "nfs-fh.preload";

pub fn read_snapshot_meta(snapshot_dir: &Path) -> Option<SnapshotMeta> {
    let vm_dir = snapshot_dir.join("vm");
    let required = [
        snapshot_dir.join("meta.json"),
        snapshot_dir.join("disk-snap.raw"),
        vm_dir.join("config.json"),
        vm_dir.join("memory-ranges"),
        vm_dir.join("state.json"),
    ];
    if !required.iter().all(|p| p.is_file()) {
        return None;
    }
    let raw = fs::read_to_string(snapshot_dir.join("meta.json")).ok()?;
    let val = json::parse(&raw).ok()?;
    let fingerprint = val.get_str("fingerprint")?.to_string();
    let created_epoch = val.get_u64("created_epoch").unwrap_or(0);
    let prewarm = val.get("prewarm").and_then(PrewarmMeta::from_json);
    Some(SnapshotMeta {
        fingerprint,
        created_epoch,
        prewarm,
    })
}

pub fn prewarm_status_json(meta: Option<&SnapshotMeta>) -> JsonValue {
    meta.and_then(|m| m.prewarm.as_ref())
        .map_or(JsonValue::Null, PrewarmMeta::to_json)
}

pub fn snapshot_is_valid(snapshot_dir: &Path, expected_fp: &str) -> Option<SnapshotMeta> {
    let meta = read_snapshot_meta(snapshot_dir)?;
    if meta.fingerprint == expected_fp {
        Some(meta)
    } else {
        None
    }
}

/// Cloud Hypervisor writes `vm/{config.json,memory-ranges,state.json}` as 0600.
/// External builders run as `nixbldN`, which reaches the snapshot only through
/// the daemon's group, so published snapshot files must be group-readable.
pub fn make_snapshot_group_readable(snapshot_dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(snapshot_dir.join("vm"))? {
        let path = entry?.path();
        let mode = fs::metadata(&path)?.permissions().mode() & 0o7777;
        if mode & 0o040 == 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o040))?;
        }
    }
    Ok(())
}

pub fn snapshot_lock_path(snapshot_dir: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lock", snapshot_dir.display()))
}

/// Create a fresh `0700` randomized directory (never reusing an existing or
/// attacker-precreated path), keeping Unix socket paths inside it under 100 bytes.
fn create_secure_temp_dir(preferred_base: Option<&Path>, prefix: &str) -> io::Result<PathBuf> {
    let pid = sys::current_pid();
    let mut bases: Vec<&Path> = Vec::new();
    if let Some(base) = preferred_base {
        // Reserve room for "/<prefix>-<pid>-<8hex>/p.sock" within Linux 108-byte sun_path limit
        let max_len = base.as_os_str().len() + prefix.len() + 32;
        if base.is_dir() && max_len < 100 {
            bases.push(base);
        }
    }
    bases.push(Path::new("/tmp"));

    let mut last_err: Option<io::Error> = None;
    for base in bases {
        for _ in 0..16 {
            let rand_suffix = (sys::random_u64() & 0xffff_ffff) as u32;
            let cand = base.join(format!("{prefix}-{pid}-{rand_suffix:08x}"));
            match DirBuilder::new().mode(0o700).create(&cand) {
                Ok(()) => return Ok(cand),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create unique 0700 temporary directory",
        )
    }))
}

fn ensure_standalone_slots_dir() -> io::Result<PathBuf> {
    let uid = sys::effective_uid();
    let dir = PathBuf::from(format!("/tmp/orchard-standalone-slots-{uid}"));
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => Ok(dir),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&dir)?;
            if !meta.file_type().is_dir() || meta.uid() != uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "standalone slot directory {} is not a directory owned by uid {uid}",
                        dir.display()
                    ),
                ));
            }
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            Ok(dir)
        }
        Err(e) => Err(e),
    }
}

// --- Concurrency Slot Guard (daemon RPC with local flock fallback) ---

struct SlotGuard {
    control_socket: PathBuf,
    job_id: String,
    daemon_managed: bool,
    released: bool,
    _local_lock: Option<FileLock>,
}

impl SlotGuard {
    fn acquire(cfg: &Config, job_id: &str, input_paths: &[String]) -> Result<Self, String> {
        // Quick status check so builds started during first-time async provisioning
        // print a helpful progress message before waiting on `acquire_slot`.
        if let Ok(st) = rpc::rpc_call(
            &cfg.control_socket,
            &JsonValue::object([("op", JsonValue::from("status"))]),
            Duration::from_secs(2),
        ) {
            if st.get_bool("provisioning_ready") == Some(false) {
                let phase = st.get_str("provisioning_phase").unwrap_or("initializing");
                let detail = st.get_str("provisioning_detail").unwrap_or("");
                eprintln!(
                    "orchard(ext): waiting for nix-orchard daemon initialization ({phase}: {detail})..."
                );
            }
        }
        let input_names = prewarm::record_names(input_paths);
        let req = JsonValue::object([
            ("op", JsonValue::from("acquire_slot")),
            ("job_id", JsonValue::from(job_id)),
            ("pid", JsonValue::from(sys::current_pid())),
            ("input_names", JsonValue::from(input_names)),
        ]);
        match rpc::rpc_call(&cfg.control_socket, &req, Duration::from_secs(3600)) {
            Ok(_) => Ok(Self {
                control_socket: cfg.control_socket.clone(),
                job_id: job_id.to_string(),
                daemon_managed: true,
                released: false,
                _local_lock: None,
            }),
            Err(e) if e.is_unavailable() => {
                // Standalone fallback: acquire one of max_concurrent_vms flock files
                // in a per-uid /tmp directory so root nix-daemon never touches state_dir.
                let slots_dir = ensure_standalone_slots_dir()
                    .map_err(|err| format!("failed to prepare standalone slot dir: {err}"))?;
                let max = cfg.external_builder.max_concurrent_vms.max(1);
                loop {
                    if sys::shutdown_requested() {
                        return Err("interrupted while waiting for build slot".into());
                    }
                    for i in 0..max {
                        let p = slots_dir.join(format!("slot-{i}.lock"));
                        match FileLock::try_lock_exclusive(&p) {
                            Ok(Some(lock)) => {
                                return Ok(Self {
                                    control_socket: cfg.control_socket.clone(),
                                    job_id: job_id.to_string(),
                                    daemon_managed: false,
                                    released: false,
                                    _local_lock: Some(lock),
                                });
                            }
                            Ok(None) => continue,
                            Err(err) => {
                                return Err(format!("failed to acquire local slot lock: {err}"));
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
            Err(e) => Err(format!("failed to acquire build slot from daemon: {e}")),
        }
    }

    fn report_and_release(
        &mut self,
        rc: i32,
        restore_ms: u64,
        total_ms: u64,
        mode: &str,
        panicked: bool,
    ) {
        if self.released {
            return;
        }
        self.released = true;
        if self.daemon_managed {
            let req = JsonValue::object([
                ("op", JsonValue::from("release_slot")),
                ("job_id", JsonValue::from(self.job_id.as_str())),
                ("rc", JsonValue::from(rc)),
                ("restore_ms", JsonValue::from(restore_ms)),
                ("total_ms", JsonValue::from(total_ms)),
                ("mode", JsonValue::from(mode)),
                ("panicked", JsonValue::from(panicked)),
            ]);
            let _ = rpc::rpc_call(&self.control_socket, &req, Duration::from_secs(5));
        }
        self._local_lock = None;
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if !self.released {
            self.report_and_release(-1, 0, 0, "aborted", false);
        }
    }
}

// --- Framed + Legacy Guest Control Protocol ---

fn write_framed_cmd(stream: &mut TcpStream, cmd: &str) -> io::Result<()> {
    let bytes = cmd.as_bytes();
    let len = bytes.len() as u32;
    let mut header = [0u8; 5];
    header[0] = FRAME_MAGIC;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(bytes)?;
    stream.flush()
}

/// Read one guest frame `[type: u8][len: u32 BE][payload]`.
/// Returns `Ok(None)` on clean EOF, `Err(InvalidData)` if first byte is not a valid frame type.
fn read_guest_frame(stream: &mut TcpStream) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut ftype = [0u8; 1];
    match stream.read_exact(&mut ftype) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let t = ftype[0];
    if !(FRAME_OK..=FRAME_PONG).contains(&t) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("non-frame reply byte 0x{t:02x}"),
        ));
    }
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("guest frame payload too large ({len} bytes)"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok(Some((t, payload)))
}

fn legacy_ctl_exchange(ctrl_port: u16, line: &str, timeout: Duration) -> Option<String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], ctrl_port));
    let mut s = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let wire = format!("{line}\n");
    s.write_all(wire.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    loop {
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.contains(&b'\n') {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn try_framed_ping(ctrl_port: u16, timeout: Duration) -> Result<bool, bool> {
    // Ok(true) = framed PONG received
    // Ok(false) = legacy guest detected (non-frame response)
    // Err(true) = transient connect/timeout error (retry)
    let addr = SocketAddr::from(([127, 0, 0, 1], ctrl_port));
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|_| true)?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    write_framed_cmd(&mut s, "FPING").map_err(|_| true)?;
    match read_guest_frame(&mut s) {
        Ok(Some((FRAME_PONG, _))) | Ok(Some((FRAME_OK, _))) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(false),
        _ => Err(true),
    }
}

fn wait_for_guest_ping(
    ctrl_port: u16,
    ch_proc: &mut ManagedChild,
    timeout: Duration,
) -> Result<bool, String> {
    // Returns Ok(true) if guest supports framed protocol, Ok(false) if legacy text protocol
    let deadline = Instant::now() + timeout;
    let mut try_framed = true;
    while Instant::now() < deadline {
        if sys::shutdown_requested() {
            return Err("interrupted while waiting for guest control agent".into());
        }
        if let Ok(Some(st)) = ch_proc.try_wait() {
            return Err(format!(
                "cloud-hypervisor exited before guest control agent responded ({st})"
            ));
        }
        if try_framed {
            match try_framed_ping(ctrl_port, Duration::from_secs(1)) {
                Ok(true) => return Ok(true),
                Ok(false) => {
                    try_framed = false;
                }
                Err(_) => {}
            }
        }
        if !try_framed
            && legacy_ctl_exchange(ctrl_port, "PING", Duration::from_secs(1)).as_deref()
                == Some("PONG")
        {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "timed out after {}s waiting for guest orchard-ext-ctl PING/PONG",
        timeout.as_secs()
    ))
}

/// Send one framed command and collect its streamed output until `DONE`.
fn run_framed_command(
    ctrl_port: u16,
    cmd: &str,
    timeout: Duration,
) -> Result<(i32, String), String> {
    let verb = cmd.split_whitespace().next().unwrap_or("?");
    let addr = SocketAddr::from(([127, 0, 0, 1], ctrl_port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect for {verb} failed: {e}"))?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    write_framed_cmd(&mut s, cmd).map_err(|e| format!("write {verb} failed: {e}"))?;
    let mut log = Vec::new();
    loop {
        match read_guest_frame(&mut s) {
            Ok(Some((FRAME_DONE, payload))) => {
                let rc = String::from_utf8_lossy(&payload)
                    .split_whitespace()
                    .next()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(1);
                return Ok((rc, String::from_utf8_lossy(&log).into_owned()));
            }
            Ok(Some((FRAME_LOG, payload))) => log.extend_from_slice(&payload),
            Ok(Some((FRAME_STAGE | FRAME_OK, _))) => continue,
            Ok(Some((FRAME_ERR, payload))) => {
                return Err(format!(
                    "guest {verb} error: {}",
                    String::from_utf8_lossy(&payload)
                ));
            }
            Ok(other) => return Err(format!("unexpected {verb} frame: {other:?}")),
            Err(e) => return Err(format!("{verb} read failed: {e}")),
        }
    }
}

/// Upper bound for mounting the store and pre-warming in the capture guest;
/// `dyld-prewarm` kills each child after 10 s, so this only trips on a hung guest.
const FWARM_TIMEOUT: Duration = Duration::from_secs(600);

struct WarmOutcome {
    roots: usize,
    report: BTreeMap<String, String>,
}

fn guest_warm_store(
    ctrl_port: u16,
    framed: bool,
    store_export: &str,
    prewarm_path: Option<&str>,
    jobs: u32,
    roots: &[String],
    debug: bool,
) -> Result<WarmOutcome, String> {
    if !framed {
        let extra = prewarm_path
            .filter(|s| !s.is_empty())
            .map(|s| format!(" {s}"))
            .unwrap_or_default();
        let cmd = format!("WARM {NFS_PORT} {MOUNT_PORT} {store_export}{extra}");
        let rep = legacy_ctl_exchange(ctrl_port, &cmd, Duration::from_secs(30));
        if rep.as_deref() != Some("WARMED 0") {
            return Err(format!("guest WARM failed: {rep:?}"));
        }
        return Ok(WarmOutcome {
            roots: 0,
            report: BTreeMap::new(),
        });
    }
    let (cmd, used) = prewarm::fwarm_command(store_export, jobs, prewarm_path, roots);
    if used < roots.len() {
        eprintln!(
            "orchard(snap): WARN: FWARM frame holds {used} of {} pre-warm roots",
            roots.len()
        );
    }
    let (rc, log) = run_framed_command(ctrl_port, &cmd, FWARM_TIMEOUT)?;
    if debug {
        eprint!("{log}");
    }
    if rc != 0 {
        return Err(format!("guest FWARM returned rc={rc}: {}", log.trim()));
    }
    Ok(WarmOutcome {
        roots: used,
        report: prewarm::parse_report(&log),
    })
}

/// Self-check right before `vm.pause`, in the boot and mounts the snapshot
/// captures. A capture VM resumed after `vm.snapshot` never answers on its
/// vhost-user network again, so the check cannot run after the snapshot; the
/// probe (`true --version` when available) exits and leaves no process behind.
fn finish_prewarm(ctrl_port: u16, warm: &WarmOutcome, debug: bool) -> PrewarmMeta {
    let num = |r: &BTreeMap<String, String>, k: &str| -> u64 {
        r.get(k).and_then(|v| v.parse().ok()).unwrap_or(0)
    };
    let secs: f64 = warm
        .report
        .get("secs")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0);
    let mut meta = PrewarmMeta {
        roots: warm.roots as u64,
        built: num(&warm.report, "built"),
        rejected: num(&warm.report, "rejected"),
        closures: 0,
        prewarm_ms: (secs * 1000.0) as u64,
        selfcheck: "fail".into(),
        error: None,
    };
    let tool_rc = warm
        .report
        .get("rc")
        .map(String::as_str)
        .unwrap_or("missing");
    if tool_rc != "0" {
        meta.error = Some(format!("dyld-prewarm exit status {tool_rc}"));
    }
    match run_framed_command(ctrl_port, "FCHECK", Duration::from_secs(60)) {
        Ok((rc, log)) => {
            if debug {
                eprint!("{log}");
            }
            meta.closures = num(&prewarm::parse_report(&log), "closures");
            if rc == 0 {
                meta.selfcheck = "pass".into();
            } else {
                meta.error
                    .get_or_insert(format!("self-check exit status {rc}: {}", log.trim()));
            }
        }
        Err(e) => meta.error = Some(format!("self-check failed: {e}")),
    }
    meta
}

/// The pre-warm roots for this capture: hot paths with a trusted signature.
fn prewarm_roots(cfg: &Config) -> Result<Vec<String>, String> {
    let hot = prewarm::load_history(&cfg.state_dir).hot_set();
    if hot.is_empty() {
        return Ok(Vec::new());
    }
    let trusted = prewarm::select_trusted(&cfg.tools.nix, &hot)?;
    eprintln!(
        "orchard(snap): pre-warm set: {} hot paths, {} with a trusted signature",
        hot.len(),
        trusted.len()
    );
    Ok(trusted)
}

enum GuestSession {
    Framed(TcpStream),
    Legacy(TcpStream),
}

/// Floor for waiting on the RUN acknowledgement once the agent answered PING.
const MIN_RUN_ACK_WAIT: Duration = Duration::from_secs(30);

/// Start the build in the guest.
///
/// `FRUN`/`RUN` is not idempotent: the guest replies OK, closes its listener and
/// streams the build over that one connection. Readiness is therefore proven
/// with the idempotent PING first, and the run command is sent exactly once,
/// waiting for its OK for the whole remaining deadline. A cold-booting guest
/// can take seconds to answer; abandoning the connection would orphan a build
/// that is already running.
fn trigger_guest_run(
    ctrl_port: u16,
    ch_proc: &mut ManagedChild,
    store_export: &str,
    ctrl_export: &str,
    timeout: Duration,
) -> Result<GuestSession, String> {
    let deadline = Instant::now() + timeout;
    let framed = wait_for_guest_ping(ctrl_port, ch_proc, timeout)?;
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(MIN_RUN_ACK_WAIT);

    let addr = SocketAddr::from(([127, 0, 0, 1], ctrl_port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect for guest RUN failed: {e}"))?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(remaining));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let args = format!("{epoch} {NFS_PORT} {MOUNT_PORT} {store_export} {ctrl_export}");

    if framed {
        write_framed_cmd(&mut s, &format!("FRUN {args}"))
            .map_err(|e| format!("write FRUN failed: {e}"))?;
        return match read_guest_frame(&mut s) {
            Ok(Some((FRAME_OK, _))) => {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                Ok(GuestSession::Framed(s))
            }
            other => Err(format!("guest did not acknowledge FRUN: {other:?}")),
        };
    }

    s.write_all(format!("RUN {args}\n").as_bytes())
        .map_err(|e| format!("write RUN failed: {e}"))?;
    let mut buf = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while buf.len() < 128 {
        match s.read(&mut b) {
            Ok(1) if b[0] == b'\n' => break,
            Ok(1) => buf.push(b[0]),
            Ok(_) => break,
            Err(e) => return Err(format!("guest did not acknowledge RUN: {e}")),
        }
    }
    if String::from_utf8_lossy(&buf).trim() != "OK" {
        return Err(format!(
            "guest did not acknowledge RUN: {:?}",
            String::from_utf8_lossy(&buf)
        ));
    }
    let _ = s.set_nonblocking(true);
    Ok(GuestSession::Legacy(s))
}

fn flush_build_log_file(build_log_file: &Path, log_pos: &mut u64) {
    let Ok(mut f) = File::open(build_log_file) else {
        return;
    };
    if f.seek(SeekFrom::Start(*log_pos)).is_err() {
        return;
    }
    let mut buf = Vec::new();
    if let Ok(n) = f.read_to_end(&mut buf) {
        if n > 0 {
            let mut out = io::stdout();
            let _ = out.write_all(&buf);
            let _ = out.flush();
            *log_pos += n as u64;
        }
    }
}

/// Execute a single Nix `external-builders` v1 derivation build.
pub fn run_external_build(
    cfg: &Config,
    build_json_path: &Path,
    timing_file: Option<&Path>,
    debug: bool,
) -> i32 {
    if let Err(e) = sys::enter_private_netns() {
        eprintln!(
            "orchard(ext): cannot isolate the build in a private user+net namespace ({e}); \
             unprivileged user namespaces must be enabled for the build user"
        );
        return 1;
    }
    sys::install_signal_handlers();

    let raw_req = match fs::read_to_string(build_json_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "orchard(ext): failed to read {}: {e}",
                build_json_path.display()
            );
            return 1;
        }
    };
    let req = match BuildRequest::from_json_str(&raw_req) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            return 1;
        }
    };

    let pid = sys::current_pid();
    let job_id = format!("ext-{pid}");
    let mut slot_guard = match SlotGuard::acquire(cfg, &job_id, &req.input_paths) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            return 1;
        }
    };

    let t_start = Instant::now();
    let top_tmp = fs::canonicalize(&req.top_tmp_dir)
        .unwrap_or_else(|_| PathBuf::from(&req.top_tmp_dir));
    let real_store = fs::canonicalize(&req.real_store_dir)
        .unwrap_or_else(|_| PathBuf::from(&req.real_store_dir));

    let ctrl_dir = top_tmp.join(".orchard");
    if let Err(e) = fs::create_dir_all(&ctrl_dir) {
        eprintln!("orchard(ext): failed to create {}: {e}", ctrl_dir.display());
        return 1;
    }

    let exit_code_file = ctrl_dir.join("exit-code");
    let started_file = ctrl_dir.join("started");
    let build_log_file = ctrl_dir.join("build.log");
    let run_sh_file = ctrl_dir.join("run.sh");
    let console_log = ctrl_dir.join("console.log");
    let exports_file = ctrl_dir.join("unfsd.exports");
    let disk_overlay = ctrl_dir.join(format!("disk-{pid}.raw"));
    let snap_view_dir = ctrl_dir.join(format!("snap-view-{pid}"));
    let sock_dir = match create_secure_temp_dir(None, "orchard-ext") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("orchard(ext): failed to create private socket dir: {e}");
            return 1;
        }
    };
    let passt_sock = sock_dir.join("p.sock");
    let api_sock = sock_dir.join("a.sock");

    for p in [&exit_code_file, &started_file, &build_log_file] {
        let _ = fs::remove_file(p);
    }

    let run_sh = generate_run_script(&req, cfg.resources.cpus);
    if let Err(e) = fs::write(&run_sh_file, run_sh) {
        eprintln!("orchard(ext): failed to write run.sh: {e}");
        storage::make_writable_and_remove_all(&sock_dir);
        return 1;
    }
    let _ = fs::set_permissions(&run_sh_file, fs::Permissions::from_mode(0o755));
    let _ = File::create(&build_log_file);
    let _ = File::create(&console_log);

    // Hold shared read-only flock on snapshot lock file across restore & VM lifetime
    // so a concurrent snapshot swap cannot unlink `memory-ranges` under an active
    // `ondemand` VM, while NEVER creating or writing files inside `state_dir`.
    let snap_dir = &cfg.external_builder.snapshot_dir;
    let snap_lock_file = snapshot_lock_path(snap_dir);
    let (_snap_lock, snap_lock_ready) = if cfg.lifecycle.snapshot_enable {
        match FileLock::lock_shared_readonly(&snap_lock_file) {
            Ok(Some(lock)) => (Some(lock), true),
            Ok(None) => {
                if snap_dir.exists() {
                    eprintln!(
                        "orchard(ext): warning: snapshot lock {} missing; forcing cold boot",
                        snap_lock_file.display()
                    );
                }
                (None, false)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                storage::make_writable_and_remove_all(&sock_dir);
                return 143;
            }
            Err(e) => {
                eprintln!(
                    "orchard(ext): warning: failed to lock {}: {e}; forcing cold boot",
                    snap_lock_file.display()
                );
                (None, false)
            }
        }
    } else {
        (None, false)
    };

    let fp = cfg.snapshot_fingerprint();
    let snap_meta = if cfg.lifecycle.snapshot_enable && snap_lock_ready {
        let m = snapshot_is_valid(snap_dir, &fp);
        if m.is_none() && debug {
            eprintln!(
                "orchard(ext): warm snapshot {} absent or stale; falling back to cold boot",
                snap_dir.display()
            );
        }
        m
    } else {
        None
    };
    let use_snapshot = snap_meta.is_some();

    let real_store_str = real_store.to_string_lossy().into_owned();
    let top_tmp_str = top_tmp.to_string_lossy().into_owned();

    let cleanup_files = || {
        for p in [&disk_overlay, &exports_file] {
            let _ = fs::remove_file(p);
        }
        if snap_view_dir.exists() {
            storage::make_writable_and_remove_all(&snap_view_dir);
        }
        storage::make_writable_and_remove_all(&sock_dir);
    };

    let exports = if real_store == top_tmp {
        vec![real_store.clone()]
    } else {
        vec![real_store.clone(), top_tmp.clone()]
    };

    let fh_preload = snap_dir.join(FH_PRELOAD_FILE);
    let unfsd_env: &[(&str, &Path)] = if use_snapshot && fh_preload.is_file() {
        &[("UNFSD_FH_PRELOAD", &fh_preload)]
    } else {
        &[]
    };
    let _unfsd = match vmm::start_unfsd(
        &cfg.tools.unfsd,
        &exports_file,
        &exports,
        NFS_PORT,
        MOUNT_PORT,
        unfsd_env,
        debug,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            cleanup_files();
            return 1;
        }
    };

    let _passt = match vmm::start_passt_external(&cfg.tools.passt, &passt_sock, CTRL_PORT, debug) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            cleanup_files();
            return 1;
        }
    };

    // Nix external-builders protocol v1 handshake: {0x02, 0x0A} on stdout before build logs
    {
        let mut stdout = io::stdout();
        if let Err(e) = stdout.write_all(b"\x02\n").and_then(|_| stdout.flush()) {
            eprintln!("orchard(ext): failed to write Nix handshake: {e}");
            cleanup_files();
            return 1;
        }
    }

    let t_prep_ms = t_start.elapsed().as_millis() as u64;

    let mut ch_proc = if use_snapshot {
        let disk_snap = snap_dir.join("disk-snap.raw");
        if let Err(e) = storage::clone_disk_cow(&disk_snap, &disk_overlay) {
            eprintln!("orchard(ext): failed to clone snapshot disk: {e}");
            cleanup_files();
            return 1;
        }
        if let Err(e) = ch::create_snap_view(
            snap_dir,
            &snap_view_dir,
            &disk_overlay,
            &passt_sock,
            &console_log,
        ) {
            eprintln!("orchard(ext): failed to create snap-view: {e}");
            cleanup_files();
            return 1;
        }
        let rmode = cfg.external_builder.restore_mode.resolve();
        match vmm::start_cloud_hypervisor_restore(cfg, &api_sock, &snap_view_dir, rmode, debug) {
            Ok((p, _)) => p,
            Err(e) => {
                eprintln!("orchard(ext): {e}");
                cleanup_files();
                return 1;
            }
        }
    } else {
        let initrd_path = match ch::prepare_combined_initrd_readonly(
            &cfg.tools.guest_base_initrd,
            &cfg.resolved_kc_path(),
            &cfg.initrd_cache_dir(),
            &ctrl_dir,
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("orchard(ext): failed to prepare combined initrd: {e}");
                cleanup_files();
                return 1;
            }
        };
        if let Err(e) = storage::clone_disk_cow(&cfg.resolved_disk_path(), &disk_overlay) {
            eprintln!("orchard(ext): failed to clone base disk: {e}");
            cleanup_files();
            return 1;
        }
        let disk_is_qcow2 = storage::is_qcow2(&disk_overlay);
        match vmm::start_cloud_hypervisor_cold(
            cfg,
            &ChColdParams {
                api_sock: &api_sock,
                initrd_path: &initrd_path,
                disk_path: &disk_overlay,
                disk_is_qcow2,
                extra_store_disk: None,
                passt_sock: Some(&passt_sock),
                tap_iface: None,
                console_log: &console_log,
                quiet_console: !debug,
                debug,
            },
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("orchard(ext): {e}");
                cleanup_files();
                return 1;
            }
        }
    };

    if let Err(e) = vmm::wait_for_ch_running(&api_sock, &mut ch_proc, Duration::from_secs(15)) {
        eprintln!("orchard(ext): {e}");
        drop(ch_proc);
        cleanup_files();
        return 1;
    }
    let t_vm_running_ms = t_start.elapsed().as_millis() as u64;

    let run_timeout = if use_snapshot {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(cfg.lifecycle.boot_timeout_sec)
    };
    let session = match trigger_guest_run(
        CTRL_PORT,
        &mut ch_proc,
        &real_store_str,
        &top_tmp_str,
        run_timeout,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            drop(ch_proc);
            let panicked = vmm::scan_console_panic(&console_log).is_some();
            if debug || panicked {
                vmm::dump_console_tail(&console_log, 60);
            }
            cleanup_partial_outputs(&req);
            cleanup_files();
            slot_guard.report_and_release(
                1,
                t_vm_running_ms,
                t_start.elapsed().as_millis() as u64,
                if use_snapshot { "warm-snapshot" } else { "cold-boot" },
                panicked,
            );
            return 1;
        }
    };
    let t_run_ok_ms = t_start.elapsed().as_millis() as u64;

    let mut done_rc: Option<i32> = None;
    let mut log_pos: u64 = 0;
    let deadline = Instant::now() + Duration::from_secs(cfg.external_builder.timeout_sec);
    let protocol_label: &str;

    match session {
        GuestSession::Framed(mut stream) => {
            protocol_label = "framed";
            let fd = stream.as_raw_fd();
            while Instant::now() < deadline {
                if sys::shutdown_requested() {
                    break;
                }
                match sys::poll_readable(fd, 50) {
                    Ok(true) => match read_guest_frame(&mut stream) {
                        Ok(Some((FRAME_LOG, payload))) => {
                            let mut out = io::stdout();
                            let _ = out.write_all(&payload);
                            let _ = out.flush();
                        }
                        Ok(Some((FRAME_STAGE, payload))) => {
                            if debug {
                                eprintln!(
                                    "orchard(ext): stage: {}",
                                    String::from_utf8_lossy(&payload).trim()
                                );
                            }
                        }
                        Ok(Some((FRAME_DONE, payload))) => {
                            let txt = String::from_utf8_lossy(&payload);
                            done_rc = txt
                                .split_whitespace()
                                .next()
                                .and_then(|t| t.parse::<i32>().ok());
                            break;
                        }
                        Ok(Some((FRAME_ERR, payload))) => {
                            eprintln!(
                                "orchard(ext): guest error: {}",
                                String::from_utf8_lossy(&payload).trim()
                            );
                            done_rc = Some(1);
                            break;
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    },
                    Ok(false) => {}
                    Err(_) => break,
                }
                if !ch_proc.is_alive() {
                    break;
                }
            }
        }
        GuestSession::Legacy(mut stream) => {
            protocol_label = "legacy";
            let fd = stream.as_raw_fd();
            let mut ctl_buf = Vec::with_capacity(256);
            let mut tmp = [0u8; 512];
            while Instant::now() < deadline {
                if sys::shutdown_requested() {
                    break;
                }
                flush_build_log_file(&build_log_file, &mut log_pos);
                if matches!(sys::poll_readable(fd, 50), Ok(true)) {
                    match stream.read(&mut tmp) {
                        Ok(0) => {
                            flush_build_log_file(&build_log_file, &mut log_pos);
                            break;
                        }
                        Ok(n) => {
                            ctl_buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = ctl_buf.iter().position(|&b| b == b'\n') {
                                let line = String::from_utf8_lossy(&ctl_buf[..pos])
                                    .trim()
                                    .to_string();
                                if let Some(rest) = line.strip_prefix("DONE ") {
                                    done_rc = rest
                                        .split_whitespace()
                                        .next()
                                        .and_then(|t| t.parse::<i32>().ok());
                                }
                                flush_build_log_file(&build_log_file, &mut log_pos);
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => break,
                    }
                }
                if exit_code_file.is_file() {
                    thread::sleep(Duration::from_millis(80));
                    flush_build_log_file(&build_log_file, &mut log_pos);
                    break;
                }
                if !ch_proc.is_alive() {
                    flush_build_log_file(&build_log_file, &mut log_pos);
                    break;
                }
            }
        }
    }

    // Tear down VM & helpers explicitly before inspecting final exit status
    drop(ch_proc);
    drop(_passt);
    drop(_unfsd);
    if protocol_label == "legacy" {
        flush_build_log_file(&build_log_file, &mut log_pos);
    }

    let panic_lines = vmm::scan_console_panic(&console_log);
    let panicked = panic_lines.is_some();
    let total_ms = t_start.elapsed().as_millis() as u64;
    let mode_label = if use_snapshot {
        "warm-snapshot"
    } else {
        "cold-boot"
    };

    if sys::shutdown_requested() {
        cleanup_partial_outputs(&req);
        cleanup_files();
        slot_guard.report_and_release(143, t_run_ok_ms, total_ms, mode_label, panicked);
        return 143;
    }

    let final_rc = if let Some(rc) = done_rc {
        Some(rc)
    } else if exit_code_file.is_file() {
        fs::read_to_string(&exit_code_file)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
    } else {
        None
    };

    if let Some(tf) = timing_file {
        let timing = JsonValue::object([
            ("mode", JsonValue::from(mode_label)),
            ("protocol", JsonValue::from(protocol_label)),
            ("prep_ms", JsonValue::from(t_prep_ms)),
            ("vm_running_ms", JsonValue::from(t_vm_running_ms)),
            ("run_ok_ms", JsonValue::from(t_run_ok_ms)),
            ("total_ms", JsonValue::from(total_ms)),
            ("rc", JsonValue::from(final_rc.unwrap_or(-1))),
            ("panicked", JsonValue::from(panicked)),
        ]);
        let _ = fs::write(tf, timing.to_string_pretty() + "\n");
    }

    let exit_status = match final_rc {
        Some(0) => 0,
        Some(rc) => {
            cleanup_partial_outputs(&req);
            if let Some(lines) = &panic_lines {
                eprintln!("orchard(ext): XNU kernel panic detected in guest console:");
                for l in lines {
                    eprintln!("  {l}");
                }
            }
            if (1..=255).contains(&rc) { rc } else { 1 }
        }
        None => {
            cleanup_partial_outputs(&req);
            if let Some(lines) = &panic_lines {
                eprintln!("orchard(ext): XNU kernel panic detected in guest console:");
                for l in lines {
                    eprintln!("  {l}");
                }
            } else if debug {
                vmm::dump_console_tail(&console_log, 40);
            }
            eprintln!(
                "orchard(ext): guest stopped without reporting exit code (boot/mount failure or timeout)"
            );
            1
        }
    };

    cleanup_files();
    slot_guard.report_and_release(exit_status, t_run_ok_ms, total_ms, mode_label, panicked);
    exit_status
}

/// Capture a warm Cloud Hypervisor snapshot for `external-builder` mode using
/// native HTTP API (`vm.pause` + `vm.snapshot`) and atomic directory replacement
/// guarded by an exclusive `flock`.
pub fn capture_external_snapshot(
    cfg: &Config,
    prewarm_path: Option<&str>,
    debug: bool,
) -> Result<JsonValue, String> {
    capture_external_snapshot_with_swap_hook(cfg, prewarm_path, debug, || ())
}

/// Variant of `capture_external_snapshot` allowing `orchard daemon` to pause new
/// `acquire_slot` requests right before taking the exclusive snapshot swap lock
/// so active builds drain cleanly without starving `LOCK_EX`.
pub fn capture_external_snapshot_with_swap_hook<G, F>(
    cfg: &Config,
    prewarm_path: Option<&str>,
    debug: bool,
    on_before_swap: F,
) -> Result<JsonValue, String>
where
    F: FnOnce() -> G,
{
    let snap_dir = &cfg.external_builder.snapshot_dir;
    if let Some(parent) = snap_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    let pid = sys::current_pid();
    let tmp_snap = PathBuf::from(format!("{}.tmp.{pid}", snap_dir.display()));
    storage::make_writable_and_remove_all(&tmp_snap);
    fs::create_dir_all(tmp_snap.join("vm"))
        .map_err(|e| format!("failed to create {}: {e}", tmp_snap.display()))?;

    let work_dir = create_secure_temp_dir(Some(&cfg.runtime_dir), "orchard-cap")
        .map_err(|e| format!("failed to create private capture dir: {e}"))?;

    // Place temporary capture disk inside tmp_snap (same filesystem as base_disk
    // and disk-snap.raw) so ZFS/Btrfs FICLONE reflinks stay instant and /run tmpfs
    // is never filled with a multi-GiB disk image.
    let disk_overlay = tmp_snap.join(".disk-capture.raw");
    let console_log = work_dir.join("console.log");
    let passt_sock = work_dir.join("p.sock");
    let api_sock = work_dir.join("a.sock");

    let result = (|| -> Result<JsonValue, String> {
        let t0 = Instant::now();
        let initrd_path = ch::prepare_combined_initrd(
            &cfg.tools.guest_base_initrd,
            &cfg.resolved_kc_path(),
            &cfg.initrd_cache_dir(),
        )
        .map_err(|e| format!("failed to prepare combined initrd: {e}"))?;

        storage::clone_disk_cow(&cfg.resolved_disk_path(), &disk_overlay)
            .map_err(|e| format!("failed to clone base disk: {e}"))?;
        let disk_is_qcow2 = storage::is_qcow2(&disk_overlay);

        let ctrl_port = sys::pick_free_tcp_port()
            .map_err(|e| format!("failed to allocate control port: {e}"))?;
        let _passt = vmm::start_passt_external(&cfg.tools.passt, &passt_sock, ctrl_port, debug)?;

        // Builds mount the canonical real store, and the guest keeps a mount
        // only if the spec matches, so the capture pre-mounts that same export.
        // It is always the host store: the pre-warm's signature check looks the
        // roots up there, so the guest must execute exactly those files.
        let real_ws = fs::canonicalize(prewarm::STORE_DIR)
            .map_err(|e| format!("{} not accessible: {e}", prewarm::STORE_DIR))?;
        let fh_record = work_dir.join("fh.record");
        let _unfsd = vmm::start_unfsd(
            &cfg.tools.unfsd,
            &work_dir.join("warm.exports"),
            std::slice::from_ref(&real_ws),
            NFS_PORT,
            MOUNT_PORT,
            &[("UNFSD_FH_RECORD", &fh_record)],
            debug,
        )?;
        let real_ws_str = real_ws.to_string_lossy().into_owned();
        let (roots, roots_err) = match prewarm_roots(cfg) {
            Ok(r) => (r, None),
            Err(e) => (Vec::new(), Some(format!("pre-warm set: {e}"))),
        };

        let mut ch_proc = vmm::start_cloud_hypervisor_cold(
            cfg,
            &ChColdParams {
                api_sock: &api_sock,
                initrd_path: &initrd_path,
                disk_path: &disk_overlay,
                disk_is_qcow2,
                extra_store_disk: None,
                passt_sock: Some(&passt_sock),
                tap_iface: None,
                console_log: &console_log,
                quiet_console: !debug,
                debug,
            },
        )?;

        eprintln!("orchard(snap): booting macOS VM to capture external-builder warm snapshot...");
        let framed = wait_for_guest_ping(
            ctrl_port,
            &mut ch_proc,
            Duration::from_secs(cfg.lifecycle.boot_timeout_sec.max(90)),
        )?;
        let ready_ms = t0.elapsed().as_millis() as u64;
        eprintln!(
            "orchard(snap): guest orchard-ext-ctl ready in {:.2}s (protocol={})",
            ready_ms as f64 / 1000.0,
            if framed { "framed" } else { "legacy" }
        );

        let warm = guest_warm_store(
            ctrl_port,
            framed,
            &real_ws_str,
            prewarm_path,
            cfg.resources.cpus,
            &roots,
            debug,
        )?;
        let prewarm_meta = if warm.roots == 0 {
            PrewarmMeta::skipped(roots_err)
        } else {
            finish_prewarm(ctrl_port, &warm, debug)
        };
        if let Some(e) = &prewarm_meta.error {
            eprintln!("orchard(snap): WARN: dyld pre-warm degraded, snapshot kept: {e}");
        }
        // Final sync PING after warm mount
        let _ = wait_for_guest_ping(ctrl_port, &mut ch_proc, Duration::from_secs(5))?;
        eprintln!(
            "orchard(snap): pre-mounted /nix/store ({real_ws_str}), pre-warm roots={}",
            warm.roots
        );

        thread::sleep(Duration::from_millis(50));
        ch::vm_pause(&api_sock).map_err(|e| format!("vm.pause failed: {e}"))?;
        let dest_url = format!("file://{}/vm", tmp_snap.display());
        ch::vm_snapshot(&api_sock, &dest_url).map_err(|e| format!("vm.snapshot failed: {e}"))?;
        make_snapshot_group_readable(&tmp_snap)
            .map_err(|e| format!("failed to make snapshot group-readable: {e}"))?;
        if fh_record.is_file() {
            let dst = tmp_snap.join(FH_PRELOAD_FILE);
            fs::copy(&fh_record, &dst)
                .and_then(|_| fs::set_permissions(&dst, fs::Permissions::from_mode(0o640)))
                .map_err(|e| format!("failed to save NFS handle preload: {e}"))?;
        }

        let disk_snap = tmp_snap.join("disk-snap.raw");
        let clone_method = storage::clone_disk_cow(&disk_overlay, &disk_snap)
            .map_err(|e| format!("failed to freeze disk snapshot: {e}"))?;

        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let fp = cfg.snapshot_fingerprint();
        let meta = snapshot_meta_json(&fp, epoch, &prewarm_meta);
        fs::write(tmp_snap.join("meta.json"), meta.to_string_pretty() + "\n")
            .map_err(|e| format!("failed to write meta.json: {e}"))?;

        // Shut down capture VM & helpers and remove temporary capture disk before swap
        drop(ch_proc);
        drop(_passt);
        drop(_unfsd);
        let _ = fs::remove_file(&disk_overlay);

        // Coordinate with daemon coordinator (if running) so new acquire_slot calls
        // pause briefly while active builds drain, preventing LOCK_EX starvation.
        let _swap_guard = on_before_swap();

        let lock_path = snapshot_lock_path(snap_dir);
        let _ = sys::ensure_readable_lock_file(&lock_path);
        let _ex_lock = FileLock::lock_exclusive(&lock_path)
            .map_err(|e| format!("failed to acquire exclusive snapshot lock: {e}"))?;

        let old_snap = PathBuf::from(format!("{}.old.{pid}", snap_dir.display()));
        if old_snap.exists() {
            storage::make_writable_and_remove_all(&old_snap);
        }
        if snap_dir.exists() {
            fs::rename(snap_dir, &old_snap)
                .map_err(|e| format!("failed to move previous snapshot aside: {e}"))?;
        }
        if let Err(e) = fs::rename(&tmp_snap, snap_dir) {
            if old_snap.exists() {
                let _ = fs::rename(&old_snap, snap_dir);
            }
            return Err(format!("failed to swap new snapshot into place: {e}"));
        }
        if old_snap.exists() {
            storage::make_writable_and_remove_all(&old_snap);
        }

        let total_ms = t0.elapsed().as_millis() as u64;
        eprintln!(
            "orchard(snap): warm snapshot saved at {} (disk={}, total={:.2}s)",
            snap_dir.display(),
            clone_method.as_str(),
            total_ms as f64 / 1000.0
        );

        Ok(JsonValue::object([
            ("snapshot_dir", JsonValue::from(snap_dir.to_string_lossy().as_ref())),
            ("fingerprint", JsonValue::from(fp)),
            ("ready_ms", JsonValue::from(ready_ms)),
            ("total_ms", JsonValue::from(total_ms)),
            ("disk_clone_method", JsonValue::from(clone_method.as_str())),
            ("prewarm", prewarm_meta.to_json()),
        ]))
    })();

    if result.is_err() {
        if debug {
            vmm::dump_console_tail(&console_log, 80);
        }
        storage::make_writable_and_remove_all(&tmp_snap);
    }
    storage::make_writable_and_remove_all(&work_dir);

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// Fake orchard-ext-ctl mirroring the real agent: FPING -> PONG and keep
    /// listening; FRUN -> (slow) OK, then close the listener for good.
    fn spawn_fake_guest(ok_delay: Duration) -> (u16, thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for conn in listener.incoming() {
                let mut c = conn.unwrap();
                let mut hdr = [0u8; 5];
                c.read_exact(&mut hdr).unwrap();
                let mut cmd = vec![0u8; u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize];
                c.read_exact(&mut cmd).unwrap();
                let cmd = String::from_utf8(cmd).unwrap();
                let reply = |c: &mut std::net::TcpStream, t: u8| {
                    c.write_all(&[t, 0, 0, 0, 0]).unwrap();
                };
                if cmd.starts_with("FPING") {
                    reply(&mut c, FRAME_PONG);
                    continue;
                }
                assert!(cmd.starts_with("FRUN "), "unexpected command {cmd}");
                thread::sleep(ok_delay);
                reply(&mut c, FRAME_OK);
                // Guest closes its listener after OK; build streams over `c`.
                drop(listener);
                thread::sleep(Duration::from_millis(200));
                return;
            }
        });
        (port, handle)
    }

    fn fake_snapshot_dir(tag: &str, meta: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("orchard-meta-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("vm")).unwrap();
        for f in [
            "disk-snap.raw",
            "vm/config.json",
            "vm/memory-ranges",
            "vm/state.json",
        ] {
            fs::write(dir.join(f), b"").unwrap();
        }
        fs::write(dir.join("meta.json"), meta).unwrap();
        dir
    }

    #[test]
    fn snapshot_meta_json_records_prewarm_outcome() {
        let pw = PrewarmMeta {
            roots: 75,
            built: 400,
            rejected: 1,
            closures: 400,
            prewarm_ms: 6380,
            selfcheck: "pass".into(),
            error: Some("dyld-prewarm exit status 3".into()),
        };
        let meta = snapshot_meta_json("fp-1", 1797000000, &pw);
        let dir = fake_snapshot_dir("new", &(meta.to_string_pretty() + "\n"));
        let got = read_snapshot_meta(&dir).unwrap();
        assert_eq!(got.fingerprint, "fp-1");
        assert_eq!(got.prewarm, Some(pw));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_meta_without_prewarm_stays_readable() {
        let dir = fake_snapshot_dir(
            "old",
            r#"{"version": 2, "fingerprint": "fp-0", "created_epoch": 1, "warm_store": null}"#,
        );
        let got = read_snapshot_meta(&dir).unwrap();
        assert_eq!((got.fingerprint.as_str(), got.prewarm), ("fp-0", None));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_vm_files_become_group_readable() {
        let dir = std::env::temp_dir().join(format!("orchard-snapperm-{}", sys::current_pid()));
        let vm = dir.join("vm");
        fs::create_dir_all(&vm).unwrap();
        for (name, mode) in [("config.json", 0o600), ("memory-ranges", 0o600), ("state.json", 0o644)] {
            let p = vm.join(name);
            fs::write(&p, b"x").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }
        make_snapshot_group_readable(&dir).unwrap();
        for (name, want) in [("config.json", 0o640), ("memory-ranges", 0o640), ("state.json", 0o644)] {
            let got = fs::metadata(vm.join(name)).unwrap().permissions().mode() & 0o7777;
            assert_eq!(got, want, "{name}: {got:o}");
        }
        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn trigger_guest_run_tolerates_slow_ack_without_reconnecting() {
        let (port, guest) = spawn_fake_guest(Duration::from_millis(2500));
        let mut sleeper = Command::new("sleep");
        sleeper.arg("30");
        let mut ch = ManagedChild::spawn(sleeper, "fake-ch").unwrap();
        let res = trigger_guest_run(port, &mut ch, "/s", "/c", Duration::from_secs(20));
        assert!(matches!(res, Ok(GuestSession::Framed(_))), "handshake failed: {:?}", res.err());
        guest.join().unwrap();
    }

    #[test]
    fn validates_request_and_generates_run_script() {
        let req_json = r#"{
          "version": 1,
          "system": "aarch64-darwin",
          "builder": "/nix/store/aaaa-bash/bin/bash",
          "args": ["-e", "builder's.sh"],
          "env": {"out": "/nix/store/bbbb-out", "NIX_BUILD_CORES": "16", "NIX_LD_USE_RESPONSE_FILE": "1"},
          "inputPaths": ["/nix/store/aaaa-bash"],
          "outputs": {"out": "/nix/store/bbbb-out"},
          "storeDir": "/nix/store",
          "realStoreDir": "/nix/store",
          "tmpDir": "/tmp/nix-build/build",
          "tmpDirInSandbox": "/build",
          "topTmpDir": "/tmp/nix-build"
        }"#;
        let req = BuildRequest::from_json_str(req_json).unwrap();
        let script = generate_run_script(&req, 4);
        assert!(script.contains("'NIX_BUILD_CORES=4'"));
        assert!(script.contains("'_NIX_TEST_NO_SANDBOX=1'"));
        assert!(script.contains("'OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES'"));
        assert!(script.contains("'NIX_CC_USE_RESPONSE_FILE=0'"));
        assert!(script.contains("'NIX_LD_USE_RESPONSE_FILE=1'"));
        assert!(script.contains("exec /usr/bin/env -i \\"));
        assert!(script.contains("'builder'\"'\"'s.sh'"));
    }

    #[test]
    fn rejects_wrong_system_or_version() {
        let bad = r#"{"version": 2, "system": "aarch64-darwin"}"#;
        assert!(BuildRequest::from_json_str(bad).is_err());
        let bad_sys = r#"{"version": 1, "system": "x86_64-linux"}"#;
        assert!(BuildRequest::from_json_str(bad_sys).is_err());
    }

    #[test]
    fn framed_protocol_round_trip() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut hdr = [0u8; 5];
            conn.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], FRAME_MAGIC);
            let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
            let mut cmd = vec![0u8; len];
            conn.read_exact(&mut cmd).unwrap();
            assert_eq!(std::str::from_utf8(&cmd).unwrap(), "FPING");
            // Reply with FRAME_PONG
            conn.write_all(&[FRAME_PONG, 0, 0, 0, 0]).unwrap();
            conn.flush().unwrap();
        });
        assert_eq!(try_framed_ping(port, Duration::from_secs(2)), Ok(true));
        srv.join().unwrap();
    }

    #[test]
    fn framed_ping_detects_legacy_text_guest() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf);
            // Simulate legacy text orchard-ext-ctl replying with ASCII
            conn.write_all(b"ERR unknown command\n").unwrap();
            conn.flush().unwrap();
        });
        assert_eq!(try_framed_ping(port, Duration::from_secs(2)), Ok(false));
        srv.join().unwrap();
    }
}

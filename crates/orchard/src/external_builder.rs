//! Nix 2.32+ `external-builders` v1 implementation and warm snapshot capture.
//!
//! A build travels on the per-build stream disk (`stream`): the host writes the
//! PUT before the VM starts, the guest control agent runs it on `FRUN` and
//! pushes `LOG`/`STAGE`/`DONE` frames, and after `DONE 0` the host installs the
//! outputs from the guest's OUT (`store_install`).

use crate::ch;
use crate::config::Config;
use crate::json::{self, JsonValue};
use crate::prewarm::{self, PrewarmMeta};
use crate::rpc;
use crate::storage;
use crate::store_image::{self, ImagePlan};
use crate::store_install;
use crate::stream::{self, Nonce, PutPlan, PutSize};
use crate::sys::{self, FileLock};
use crate::vmm::{self, ChColdParams, ManagedChild};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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

/// Port passt forwards to the guest control agent, inside the private
/// namespace of the build or capture.
pub(crate) const CTRL_PORT: u16 = 17777;
pub(crate) const MIB: u64 = 1 << 20;

#[derive(Debug, Clone)]
pub struct BuildRequest {
    pub builder: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub outputs: BTreeMap<String, String>,
    pub input_paths: Vec<String>,
    pub store_dir: String,
    pub real_store_dir: String,
    pub tmp_dir: String,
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
        let tmp_dir = req_str("tmpDir")?;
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
        // The guest has no network, and Nix gives fixed-output builds network access.
        if env.get("NIX_OUTPUT_CHECKED").map(String::as_str) == Some("1") {
            return Err(
                "fixed-output derivations are not supported by the orchard external builder; \
                 build this derivation on another builder"
                    .into(),
            );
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
            tmp_dir,
            tmp_dir_in_sandbox,
            top_tmp_dir,
        })
    }

    /// Base name of a store path under `storeDir`, checked against the store grammar.
    fn store_name<'a>(&self, path: &'a str, what: &str) -> Result<&'a str, String> {
        let dir = self.store_dir.trim_end_matches('/');
        path.strip_prefix(dir)
            .and_then(|p| p.strip_prefix('/'))
            .filter(|n| prewarm::is_store_name(n))
            .ok_or_else(|| format!("{what} {path:?} is not a store path under {dir}"))
    }

    /// The declared outputs' base names.
    pub fn output_names(&self) -> Result<Vec<String>, String> {
        self.outputs
            .values()
            .map(|p| self.store_name(p, "output").map(String::from))
            .collect()
    }

    /// The inputs the guest's store image lacks: each base name with the path
    /// its contents are read from.
    fn input_sources(&self, image: &BTreeSet<String>) -> Result<Vec<(String, PathBuf)>, String> {
        let mut names = BTreeSet::new();
        for p in &self.input_paths {
            names.insert(self.store_name(p, "input")?);
        }
        let real = Path::new(&self.real_store_dir);
        Ok(names
            .into_iter()
            .filter(|n| !image.contains(*n))
            .map(|n| (n.to_string(), real.join(n)))
            .collect())
    }
}

/// Create the stream disk `stream_path` and write this build's PUT to it
/// (`orchard stream-put`): the inputs outside `image`, the names the guest's
/// store image already holds.
pub fn put_build(
    cfg: &Config,
    req: &BuildRequest,
    stream_path: &Path,
    nonce: &Nonce,
    image: &BTreeSet<String>,
) -> Result<PutSize, String> {
    let outputs = req.output_names()?;
    let inputs = req.input_sources(image)?;
    let run_sh = generate_run_script(req, cfg.resources.cpus);
    let plan = PutPlan {
        outputs: &outputs,
        inputs: &inputs,
        build_dir: Path::new(&req.tmp_dir),
        run_sh: run_sh.as_bytes(),
    };
    stream::write_put(stream_path, cfg.external_builder.stream_disk_mib * MIB, nonce, &plan)
}

/// Verify the OUT on `stream_path` and install the declared outputs into
/// `realStoreDir` (`orchard stream-get`).
pub fn get_build(
    cfg: &Config,
    req: &BuildRequest,
    stream_path: &Path,
    nonce: &Nonce,
) -> Result<store_install::Installed, String> {
    let outputs = req.output_names()?;
    let out = stream::read_out(stream_path, nonce)?;
    store_install::install(&cfg.tools.nix_store, Path::new(&req.real_store_dir), &outputs, &out)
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

#[derive(Debug, Clone)]
pub struct SnapshotMeta {
    pub fingerprint: String,
    pub created_epoch: u64,
    pub prewarm: Option<PrewarmMeta>,
    /// The store paths the snapshot's image (`disk0s2`) holds.
    pub store_image: BTreeSet<String>,
}

pub(crate) fn snapshot_meta_json(
    fp: &str,
    epoch: u64,
    prewarm: &PrewarmMeta,
    image: &ImagePlan,
) -> JsonValue {
    JsonValue::object([
        ("version", JsonValue::from(4)),
        ("fingerprint", JsonValue::from(fp)),
        ("created_epoch", JsonValue::from(epoch)),
        ("prewarm", prewarm.to_json()),
        ("store_image", store_image::manifest_json(image)),
    ])
}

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
    let store_image = store_image::manifest_from_json(val.get("store_image"))?;
    Some(SnapshotMeta {
        fingerprint,
        created_epoch,
        prewarm,
        store_image,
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
pub(crate) fn create_secure_temp_dir(
    preferred_base: Option<&Path>,
    prefix: &str,
) -> io::Result<PathBuf> {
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

/// A build's PUT as the daemon's auto-refresh sees it; zero before the PUT.
#[derive(Debug, Clone, Copy, Default)]
struct PutReport {
    size: PutSize,
    /// `created_epoch` of the snapshot the build restored; 0 on a cold boot.
    snapshot_epoch: u64,
}

struct SlotGuard {
    control_socket: PathBuf,
    job_id: String,
    daemon_managed: bool,
    released: bool,
    /// Cold boots made again after the guest stopped before its agent answered.
    boot_retries: u32,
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
                boot_retries: 0,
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
                                    boot_retries: 0,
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
        put: &PutReport,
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
                ("put_bytes", JsonValue::from(put.size.payload)),
                ("image_miss_bytes", JsonValue::from(put.size.store)),
                ("snapshot_epoch", JsonValue::from(put.snapshot_epoch)),
                ("boot_retries", JsonValue::from(self.boot_retries)),
            ]);
            let _ = rpc::rpc_call(&self.control_socket, &req, Duration::from_secs(5));
        }
        self._local_lock = None;
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if !self.released {
            self.report_and_release(-1, 0, 0, "aborted", false, &PutReport::default());
        }
    }
}

// --- Framed guest control protocol ---

pub(crate) fn write_framed_cmd(stream: &mut TcpStream, cmd: &str) -> io::Result<()> {
    let bytes = cmd.as_bytes();
    let len = bytes.len() as u32;
    let mut header = [0u8; 5];
    header[0] = FRAME_MAGIC;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(bytes)?;
    stream.flush()
}

/// Read one guest frame `[type: u8][len: u32 BE][payload]`, all of it before
/// `deadline`: a guest trickling one byte at a time cannot hold the host past it.
/// Returns `Ok(None)` on clean EOF, `Err(InvalidData)` if first byte is not a valid frame type.
pub(crate) fn read_guest_frame(
    stream: &mut TcpStream,
    deadline: Instant,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut ftype = [0u8; 1];
    match read_exact_by(stream, &mut ftype, deadline) {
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
    read_exact_by(stream, &mut len_buf, deadline)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("guest frame payload too large ({len} bytes)"),
        ));
    }
    let mut payload = vec![0u8; len];
    read_exact_by(stream, &mut payload, deadline)?;
    Ok(Some((t, payload)))
}

fn read_exact_by(stream: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn try_framed_ping(ctrl_port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], ctrl_port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = s.set_nodelay(true);
    let _ = s.set_write_timeout(Some(timeout));
    write_framed_cmd(&mut s, "FPING").is_ok()
        && matches!(
            read_guest_frame(&mut s, Instant::now() + timeout),
            Ok(Some((FRAME_PONG | FRAME_OK, _)))
        )
}

/// Why a VM did not get as far as a running guest control agent.
#[derive(Debug)]
pub(crate) enum BootError {
    /// Cloud Hypervisor exited before the agent first answered: the guest
    /// stopped while booting, before it could receive any command.
    ExitedEarly(String),
    Failed(String),
}

impl std::fmt::Display for BootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExitedEarly(e) | Self::Failed(e) => f.write_str(e),
        }
    }
}

impl From<String> for BootError {
    fn from(e: String) -> Self {
        Self::Failed(e)
    }
}

impl From<BootError> for String {
    fn from(e: BootError) -> Self {
        e.to_string()
    }
}

/// Boots made again after a guest exited before its control agent answered.
pub(crate) const MAX_BOOT_RETRIES: u32 = 1;

/// Run `boot`, and run it again, at most `max_retries` times, while it fails
/// with `ExitedEarly`, calling `reset` with the failure before each retry.
/// Returns the last outcome and the retries made.
pub(crate) fn boot_retrying<T>(
    max_retries: u32,
    mut boot: impl FnMut() -> Result<T, BootError>,
    mut reset: impl FnMut(&str) -> Result<(), String>,
) -> (Result<T, BootError>, u32) {
    let mut retries = 0;
    loop {
        match boot() {
            Err(BootError::ExitedEarly(why)) if retries < max_retries => {
                retries += 1;
                if let Err(e) = reset(&why) {
                    return (Err(BootError::Failed(e)), retries);
                }
            }
            res => return (res, retries),
        }
    }
}

pub(crate) fn wait_for_guest_ping(
    ctrl_port: u16,
    ch_proc: &mut ManagedChild,
    timeout: Duration,
) -> Result<(), BootError> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if sys::shutdown_requested() {
            return Err(BootError::Failed(
                "interrupted while waiting for guest control agent".into(),
            ));
        }
        if let Ok(Some(st)) = ch_proc.try_wait() {
            return Err(BootError::ExitedEarly(format!(
                "cloud-hypervisor exited before guest control agent responded ({st})"
            )));
        }
        if try_framed_ping(ctrl_port, Duration::from_secs(1)) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(BootError::Failed(format!(
        "timed out after {}s waiting for guest orchard-ext-ctl FPING",
        timeout.as_secs()
    )))
}

/// Floor for waiting on the FRUN acknowledgement once the agent answered FPING.
const MIN_RUN_ACK_WAIT: Duration = Duration::from_secs(30);

/// Start the build in the guest.
///
/// `FRUN` is not idempotent: the guest replies OK, closes its listener and
/// streams the build over that one connection. Readiness is therefore proven
/// with the idempotent FPING first, and FRUN is sent exactly once, waiting for
/// its OK for the whole remaining deadline. A cold-booting guest can take
/// seconds to answer; abandoning the connection would orphan a build that is
/// already running.
fn trigger_guest_run(
    ctrl_port: u16,
    ch_proc: &mut ManagedChild,
    nonce: &Nonce,
    timeout: Duration,
) -> Result<TcpStream, BootError> {
    let deadline = Instant::now() + timeout;
    wait_for_guest_ping(ctrl_port, ch_proc, timeout)?;
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(MIN_RUN_ACK_WAIT);

    let addr = SocketAddr::from(([127, 0, 0, 1], ctrl_port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect for guest FRUN failed: {e}"))?;
    let _ = s.set_nodelay(true);
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    write_framed_cmd(&mut s, &format!("FRUN {epoch} {}", stream::nonce_hex(nonce)))
        .map_err(|e| format!("write FRUN failed: {e}"))?;
    match read_guest_frame(&mut s, Instant::now() + remaining) {
        Ok(Some((FRAME_OK, _))) => Ok(s),
        other => Err(format!("guest did not acknowledge FRUN: {other:?}").into()),
    }
}

/// Once a frame has started, the rest of it must follow within this long.
const FRAME_STALL: Duration = Duration::from_secs(5);

fn frame_deadline(deadline: Instant) -> Instant {
    deadline.min(Instant::now() + FRAME_STALL)
}

/// Forward the guest's build log to stdout until `DONE`. Returns its exit
/// status, or `None` when the guest stopped, timed out or broke the protocol.
fn forward_guest_frames(
    mut stream: TcpStream,
    ch_proc: &mut ManagedChild,
    deadline: Instant,
    debug: bool,
) -> Option<i32> {
    let fd = stream.as_raw_fd();
    while Instant::now() < deadline && !sys::shutdown_requested() {
        match sys::poll_readable(fd, 50) {
            Ok(true) => match read_guest_frame(&mut stream, frame_deadline(deadline)) {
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
                    return String::from_utf8_lossy(&payload)
                        .split_whitespace()
                        .next()
                        .and_then(|t| t.parse::<i32>().ok());
                }
                Ok(Some((FRAME_ERR, payload))) => {
                    eprintln!(
                        "orchard(ext): guest error: {}",
                        String::from_utf8_lossy(&payload).trim()
                    );
                    return Some(1);
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return None,
            },
            Ok(false) => {}
            Err(_) => return None,
        }
        if !ch_proc.is_alive() {
            return None;
        }
    }
    None
}

/// Create a sparse, all-zero disk image of `bytes`, readable by the owner only.
pub(crate) fn create_sparse_disk(path: &Path, bytes: u64) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .set_len(bytes)
}

/// The per-build files under `<topTmpDir>/.orchard` and the private socket
/// directory, removed on drop.
struct BuildFiles {
    console_log: PathBuf,
    disk_overlay: PathBuf,
    stream_disk: PathBuf,
    snap_view_dir: PathBuf,
    sock_dir: PathBuf,
}

impl BuildFiles {
    fn create(top_tmp: &Path) -> Result<Self, String> {
        let ctrl_dir = top_tmp.join(".orchard");
        fs::create_dir_all(&ctrl_dir)
            .map_err(|e| format!("failed to create {}: {e}", ctrl_dir.display()))?;
        let sock_dir = create_secure_temp_dir(None, "orchard-ext")
            .map_err(|e| format!("failed to create private socket dir: {e}"))?;
        let pid = sys::current_pid();
        let files = Self {
            console_log: ctrl_dir.join("console.log"),
            disk_overlay: ctrl_dir.join(format!("disk-{pid}.raw")),
            stream_disk: ctrl_dir.join(format!("stream-{pid}.raw")),
            snap_view_dir: ctrl_dir.join(format!("snap-view-{pid}")),
            sock_dir,
        };
        let _ = File::create(&files.console_log);
        Ok(files)
    }
}

impl Drop for BuildFiles {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.disk_overlay);
        let _ = fs::remove_file(&self.stream_disk);
        storage::make_writable_and_remove_all(&self.snap_view_dir);
        storage::make_writable_and_remove_all(&self.sock_dir);
    }
}

/// Start the build VM: restore the warm snapshot when `use_snapshot`, else
/// cold boot; the stream disk is its second disk either way.
fn start_build_vm(
    cfg: &Config,
    files: &BuildFiles,
    passt_sock: &Path,
    api_sock: &Path,
    use_snapshot: bool,
    debug: bool,
) -> Result<ManagedChild, String> {
    let snap_dir = &cfg.external_builder.snapshot_dir;
    if use_snapshot {
        storage::clone_disk_cow(&snap_dir.join("disk-snap.raw"), &files.disk_overlay)
            .map_err(|e| format!("failed to clone snapshot disk: {e}"))?;
        ch::create_snap_view(
            snap_dir,
            &files.snap_view_dir,
            &files.disk_overlay,
            Some(&files.stream_disk),
            passt_sock,
            &files.console_log,
        )
        .map_err(|e| format!("failed to create snap-view: {e}"))?;
        let rmode = cfg.external_builder.restore_mode.resolve();
        return vmm::start_cloud_hypervisor_restore(cfg, api_sock, &files.snap_view_dir, rmode, debug)
            .map(|(p, _)| p);
    }
    let ctrl_dir = files.disk_overlay.parent().unwrap_or(Path::new("."));
    let initrd_path = ch::prepare_combined_initrd_readonly(
        &cfg.tools.guest_base_initrd,
        &cfg.resolved_kc_path(),
        &cfg.initrd_cache_dir(),
        ctrl_dir,
    )
    .map_err(|e| format!("failed to prepare combined initrd: {e}"))?;
    storage::clone_disk_cow(&cfg.resolved_disk_path(), &files.disk_overlay)
        .map_err(|e| format!("failed to clone base disk: {e}"))?;
    vmm::start_cloud_hypervisor_cold(
        cfg,
        &ChColdParams {
            api_sock,
            initrd_path: &initrd_path,
            disk_path: &files.disk_overlay,
            disk_is_qcow2: storage::is_qcow2(&files.disk_overlay),
            second_disk: Some(&files.stream_disk),
            passt_sock: Some(passt_sock),
            tap_iface: None,
            console_log: &files.console_log,
            quiet_console: !debug,
            debug,
        },
    )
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

    let job_id = format!("ext-{}", sys::current_pid());
    let mut slot_guard = match SlotGuard::acquire(cfg, &job_id, &req.input_paths) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            return 1;
        }
    };

    let t_start = Instant::now();
    let files = match BuildFiles::create(Path::new(&req.top_tmp_dir)) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            return 1;
        }
    };
    let passt_sock = files.sock_dir.join("p.sock");
    let api_sock = files.sock_dir.join("a.sock");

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
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return 143,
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
        snapshot_is_valid(snap_dir, &fp)
    } else {
        None
    };
    let use_snapshot = snap_meta.is_some();
    let snapshot_epoch = snap_meta.as_ref().map_or(0, |m| m.created_epoch);
    // A cold boot starts from the base disk, whose store image is empty.
    let image = snap_meta.map(|m| m.store_image).unwrap_or_default();
    if cfg.lifecycle.snapshot_enable && !use_snapshot && debug {
        eprintln!(
            "orchard(ext): warm snapshot {} absent or stale; falling back to cold boot",
            snap_dir.display()
        );
    }
    let mode_label = if use_snapshot {
        "warm-snapshot"
    } else {
        "cold-boot"
    };

    let nonce = match stream::new_nonce() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("orchard(ext): cannot read a nonce from /dev/urandom: {e}");
            return 1;
        }
    };
    let t_put = Instant::now();
    let put = match put_build(cfg, &req, &files.stream_disk, &nonce, &image) {
        Ok(size) => PutReport {
            size,
            snapshot_epoch,
        },
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            return 1;
        }
    };
    let put_ms = t_put.elapsed().as_millis() as u64;

    let mut passt = match vmm::start_passt_external(&cfg.tools.passt, &passt_sock, CTRL_PORT, debug)
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            return 1;
        }
    };

    // Nix external-builders protocol v1 handshake: {0x02, 0x0A} on stdout before build logs
    {
        let mut stdout = io::stdout();
        if let Err(e) = stdout.write_all(b"\x02\n").and_then(|_| stdout.flush()) {
            eprintln!("orchard(ext): failed to write Nix handshake: {e}");
            return 1;
        }
    }

    let t_prep_ms = t_start.elapsed().as_millis() as u64;
    let run_timeout = if use_snapshot {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(cfg.lifecycle.boot_timeout_sec)
    };
    // A restored guest is past its boot; only a cold boot is tried again.
    // Each boot re-clones the base disk and Cloud Hypervisor truncates the
    // console; the stream disk is untouched until FRUN.
    let max_retries = if use_snapshot { 0 } else { MAX_BOOT_RETRIES };
    let mut t_vm_running_ms = None;
    let (booted, boot_retries) = boot_retrying(
        max_retries,
        || {
            t_vm_running_ms = None;
            let mut ch_proc =
                start_build_vm(cfg, &files, &passt_sock, &api_sock, use_snapshot, debug)?;
            vmm::wait_for_ch_running(&api_sock, &mut ch_proc, Duration::from_secs(15))?;
            let running_ms = t_start.elapsed().as_millis() as u64;
            t_vm_running_ms = Some(running_ms);
            let session = trigger_guest_run(CTRL_PORT, &mut ch_proc, &nonce, run_timeout)?;
            Ok((ch_proc, session, running_ms))
        },
        |why| {
            eprintln!(
                "orchard(ext): WARN: guest stopped before its control agent answered ({why}); booting it once more"
            );
            vmm::dump_console_tail(&files.console_log, 60);
            passt.terminate_graceful(Duration::from_secs(2));
            passt = vmm::start_passt_external(&cfg.tools.passt, &passt_sock, CTRL_PORT, debug)?;
            Ok(())
        },
    );
    slot_guard.boot_retries = boot_retries;
    let (mut ch_proc, session, t_vm_running_ms) = match booted {
        Ok(b) => b,
        Err(e) => {
            eprintln!("orchard(ext): {e}");
            let Some(t_vm_running_ms) = t_vm_running_ms else {
                return 1;
            };
            let panicked = vmm::scan_console_panic(&files.console_log).is_some();
            vmm::dump_console_tail(&files.console_log, 60);
            slot_guard.report_and_release(
                1,
                t_vm_running_ms,
                t_start.elapsed().as_millis() as u64,
                mode_label,
                panicked,
                &put,
            );
            return 1;
        }
    };
    let t_run_ok_ms = t_start.elapsed().as_millis() as u64;

    let deadline = Instant::now() + Duration::from_secs(cfg.external_builder.timeout_sec);
    let done_rc = forward_guest_frames(session, &mut ch_proc, deadline, debug);

    // The stream disk is read only once the VM and passt are gone.
    drop(ch_proc);
    drop(passt);

    let panic_lines = vmm::scan_console_panic(&files.console_log);
    let panicked = panic_lines.is_some();

    if sys::shutdown_requested() {
        let total_ms = t_start.elapsed().as_millis() as u64;
        slot_guard.report_and_release(143, t_run_ok_ms, total_ms, mode_label, panicked, &put);
        return 143;
    }

    let t_install = Instant::now();
    let installed = match done_rc {
        Some(0) => get_build(cfg, &req, &files.stream_disk, &nonce).map(Some),
        _ => Ok(None),
    };
    let install_ms = t_install.elapsed().as_millis() as u64;
    let total_ms = t_start.elapsed().as_millis() as u64;

    let exit_status = match (&done_rc, &installed) {
        (Some(0), Ok(_)) => 0,
        (Some(0), Err(e)) => {
            eprintln!("orchard(ext): installing the outputs failed: {e}");
            1
        }
        (Some(rc), _) => {
            if let Some(lines) = &panic_lines {
                eprintln!("orchard(ext): XNU kernel panic detected in guest console:");
                for l in lines {
                    eprintln!("  {l}");
                }
            }
            if (1..=255).contains(rc) { *rc } else { 1 }
        }
        (None, _) => {
            if let Some(lines) = &panic_lines {
                eprintln!("orchard(ext): XNU kernel panic detected in guest console:");
                for l in lines {
                    eprintln!("  {l}");
                }
            } else {
                vmm::dump_console_tail(&files.console_log, 40);
            }
            eprintln!(
                "orchard(ext): guest stopped without reporting exit code (boot/mount failure or timeout)"
            );
            1
        }
    };

    if let Some(tf) = timing_file {
        let out_bytes = match &installed {
            Ok(Some(i)) => i.nar_bytes,
            _ => 0,
        };
        let timing = JsonValue::object([
            ("mode", JsonValue::from(mode_label)),
            ("prep_ms", JsonValue::from(t_prep_ms)),
            ("put_bytes", JsonValue::from(put.size.payload)),
            ("image_miss_bytes", JsonValue::from(put.size.store)),
            ("put_ms", JsonValue::from(put_ms)),
            ("vm_running_ms", JsonValue::from(t_vm_running_ms)),
            ("run_ok_ms", JsonValue::from(t_run_ok_ms)),
            ("out_bytes", JsonValue::from(out_bytes)),
            ("install_ms", JsonValue::from(install_ms)),
            ("total_ms", JsonValue::from(total_ms)),
            ("rc", JsonValue::from(done_rc.unwrap_or(-1))),
            ("panicked", JsonValue::from(panicked)),
            ("boot_retries", JsonValue::from(boot_retries)),
        ]);
        let _ = fs::write(tf, timing.to_string_pretty() + "\n");
    }

    slot_guard.report_and_release(
        exit_status,
        t_run_ok_ms,
        total_ms,
        mode_label,
        panicked,
        &put,
    );
    exit_status
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn a_trickled_frame_cannot_outlast_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let guest = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(&[FRAME_LOG, 0, 0, 0, 8]);
            for _ in 0..8 {
                thread::sleep(Duration::from_millis(400));
                if s.write_all(b"x").is_err() {
                    return;
                }
            }
        });
        let mut host = TcpStream::connect(addr).unwrap();
        let start = Instant::now();

        let res = read_guest_frame(&mut host, start + Duration::from_secs(1));

        assert!(res.is_err(), "{res:?}");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        drop(host);
        guest.join().unwrap();
    }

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
        let image = ImagePlan {
            names: [A, B].into_iter().map(String::from).collect(),
            ..ImagePlan::default()
        };
        let meta = snapshot_meta_json("fp-1", 1797000000, &pw, &image);
        let dir = fake_snapshot_dir("new", &(meta.to_string_pretty() + "\n"));
        let got = read_snapshot_meta(&dir).unwrap();
        assert_eq!(got.fingerprint, "fp-1");
        assert_eq!(got.prewarm, Some(pw));
        assert_eq!(got.store_image, image.names);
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
        assert!(got.store_image.is_empty());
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
    fn only_a_guest_that_exited_before_answering_is_booted_again() {
        let exited = || Err(BootError::ExitedEarly("exit status: 0".into()));
        let timed_out = || Err(BootError::Failed("timed out".into()));
        // (boot outcomes in order, retries allowed, boots made, retries, success)
        let cold = MAX_BOOT_RETRIES;
        let cases = [
            (vec![exited(), Ok(())], cold, 2, 1, true),
            (vec![exited(), exited(), Ok(())], cold, 2, 1, false),
            (vec![timed_out(), Ok(())], cold, 1, 0, false),
            (vec![exited(), Ok(())], 0, 1, 0, false),
        ];
        for (outcomes, max, want_boots, want_retries, want_ok) in cases {
            let mut outcomes = outcomes.into_iter();
            let (mut boots, mut resets) = (0, 0);
            let (res, retries) = boot_retrying(
                max,
                || {
                    boots += 1;
                    outcomes.next().unwrap()
                },
                |_| {
                    resets += 1;
                    Ok(())
                },
            );
            assert_eq!(
                (boots, retries, resets, res.is_ok()),
                (want_boots, want_retries, want_retries, want_ok),
                "max={max}"
            );
        }
    }

    #[test]
    fn only_an_exited_vm_counts_as_stopping_before_the_agent_answered() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut gone = ManagedChild::spawn(Command::new("true"), "fake-ch").unwrap();
        let res = wait_for_guest_ping(port, &mut gone, Duration::from_secs(10));
        assert!(matches!(res, Err(BootError::ExitedEarly(_))), "{res:?}");

        let mut sleeper = Command::new("sleep");
        sleeper.arg("30");
        let mut alive = ManagedChild::spawn(sleeper, "fake-ch").unwrap();
        let res = wait_for_guest_ping(port, &mut alive, Duration::from_millis(300));
        assert!(matches!(res, Err(BootError::Failed(_))), "{res:?}");
    }

    #[test]
    fn trigger_guest_run_tolerates_slow_ack_without_reconnecting() {
        let (port, guest) = spawn_fake_guest(Duration::from_millis(2500));
        let mut sleeper = Command::new("sleep");
        sleeper.arg("30");
        let mut ch = ManagedChild::spawn(sleeper, "fake-ch").unwrap();
        let res = trigger_guest_run(port, &mut ch, &[0x5a; 16], Duration::from_secs(20));
        assert!(res.is_ok(), "handshake failed: {:?}", res.err());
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

    const A: &str = "0wr4nv5ngk78c522lwaj9pplz3ynbkya-clang-21.1.8-lib";
    const B: &str = "1vqy2528fc59p2nmrmxqvxji948n35sg-ld64-957.1";

    #[test]
    fn put_leaves_out_the_inputs_the_store_image_holds() {
        let raw = format!(
            r#"{{"version": 1, "system": "aarch64-darwin", "builder": "/bin/sh", "args": [], "env": {{}},
              "inputPaths": ["/nix/store/{A}", "/nix/store/{B}"], "outputs": {{}},
              "storeDir": "/nix/store", "realStoreDir": "/real/store",
              "tmpDir": "/t/build", "topTmpDir": "/t"}}"#
        );
        let req = BuildRequest::from_json_str(&raw).unwrap();
        let image: BTreeSet<String> = [A.to_string()].into();
        let delta = req.input_sources(&image).unwrap();
        assert_eq!(
            delta,
            vec![(B.to_string(), PathBuf::from(format!("/real/store/{B}")))]
        );
        assert_eq!(req.input_sources(&BTreeSet::new()).unwrap().len(), 2);
    }

    #[test]
    fn rejects_fixed_output_derivations() {
        let fod = r#"{
          "version": 1, "system": "aarch64-darwin", "builder": "/bin/sh", "args": [],
          "env": {"NIX_OUTPUT_CHECKED": "1", "out": "/nix/store/bbbb-out"},
          "inputPaths": [], "outputs": {"out": "/nix/store/bbbb-out"},
          "storeDir": "/nix/store", "realStoreDir": "/nix/store",
          "tmpDir": "/tmp/nix-build/build", "topTmpDir": "/tmp/nix-build"
        }"#;
        let err = BuildRequest::from_json_str(fod).unwrap_err();
        assert!(err.contains("fixed-output"), "{err}");
        let normal = fod.replace("NIX_OUTPUT_CHECKED", "NOT_CHECKED");
        assert!(BuildRequest::from_json_str(&normal).is_ok());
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
        assert!(try_framed_ping(port, Duration::from_secs(2)));
        srv.join().unwrap();
    }
}

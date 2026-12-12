//! Warm snapshot capture for `external-builder` mode.
//!
//! The capture guest unpacks the store image and runs programs from it (dyld
//! pre-warm), so it gets the build's isolation: its passt, Cloud Hypervisor
//! and control connection live in a private user+net namespace whose only
//! interface is `lo`. The daemon is multi-threaded and cannot unshare a user
//! namespace, so the capture VM runs in a child that re-executes this binary
//! (`orchard capture-vm`). The child boots twice: the first VM fills the store
//! image through a PUT and has the host fsync the disk file, then is thrown
//! away, so the gigabytes the fill left in the guest's page caches never reach
//! the snapshot's memory; the second VM boots from that disk, pre-warms and is
//! snapshotted into the staging directory. The parent checks the child used the
//! same configuration and swaps the staging directory into place under the
//! snapshot lock.

use crate::ch;
use crate::config::Config;
use crate::external_builder::{
    boot_retrying, create_secure_temp_dir, create_sparse_disk, make_snapshot_group_readable,
    read_guest_frame, snapshot_lock_path, snapshot_meta_json, wait_for_guest_ping,
    write_framed_cmd, BootError, CTRL_PORT, FRAME_DONE, FRAME_ERR, FRAME_LOG, FRAME_OK,
    FRAME_STAGE, MAX_BOOT_RETRIES, MIB,
};
use crate::json::{self, JsonValue};
use crate::prewarm::{self, PrewarmMeta, STORE_DIR};
use crate::storage;
use crate::store_image::{self, ImagePlan};
use crate::stream::{self, Nonce, PutPlan};
use crate::sys::{self, FileLock};
use crate::vmm::{self, ChColdParams, ManagedChild};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The hidden subcommand the capture child runs.
pub const CHILD_COMMAND: &str = "capture-vm";

/// The wire format requires at least one OUTPUT; the guest removes it from the
/// store image before unpacking, and the image of a fresh capture is empty.
const FILL_OUTPUT: &str = "00000000000000000000000000000000-orchard-store-fill";
/// Upper bound for unpacking the store image in the capture guest.
const FILL_TIMEOUT: Duration = Duration::from_secs(1800);
/// Upper bound for pre-warming in the capture guest; `dyld-prewarm` kills each
/// child after 10 s, so this only trips on a hung guest.
const FWARM_TIMEOUT: Duration = Duration::from_secs(600);
/// Bound on the guest log kept from one capture command.
const MAX_COMMAND_LOG: usize = 4 * 1024 * 1024;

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
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    write_framed_cmd(&mut s, cmd).map_err(|e| format!("write {verb} failed: {e}"))?;
    let deadline = Instant::now() + timeout;
    let mut log = Vec::new();
    loop {
        match read_guest_frame(&mut s, deadline) {
            Ok(Some((FRAME_DONE, payload))) => {
                let rc = String::from_utf8_lossy(&payload)
                    .split_whitespace()
                    .next()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(1);
                return Ok((rc, String::from_utf8_lossy(&log).into_owned()));
            }
            Ok(Some((FRAME_LOG, payload))) => {
                let room = MAX_COMMAND_LOG.saturating_sub(log.len());
                log.extend_from_slice(&payload[..payload.len().min(room)]);
            }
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

struct WarmOutcome {
    roots: usize,
    report: BTreeMap<String, String>,
}

fn guest_warm_store(
    ctrl_port: u16,
    jobs: u32,
    roots: &[String],
    debug: bool,
) -> Result<WarmOutcome, String> {
    let (cmd, used) = prewarm::fwarm_command(jobs, roots);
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

/// Write the PUT that fills the store image: the planned paths as STORE
/// entries, plus the BUILD, RUN and OUTPUT entries the wire format requires,
/// which the guest's `orchard-store fill` leaves unused.
fn write_fill_put(
    cfg: &Config,
    plan: &ImagePlan,
    stream_path: &Path,
    work_dir: &Path,
) -> Result<Nonce, String> {
    let empty_build = work_dir.join("fill-build");
    DirBuilder::new()
        .mode(0o700)
        .create(&empty_build)
        .map_err(|e| format!("failed to create {}: {e}", empty_build.display()))?;
    let inputs: Vec<(String, PathBuf)> = plan
        .names
        .iter()
        .map(|n| (n.clone(), Path::new(STORE_DIR).join(n)))
        .collect();
    let nonce = stream::new_nonce().map_err(|e| format!("cannot read a nonce: {e}"))?;
    let put = PutPlan {
        outputs: &[FILL_OUTPUT.to_string()],
        inputs: &inputs,
        build_dir: &empty_build,
        run_sh: b"exit 0\n",
    };
    stream::write_put(
        stream_path,
        cfg.external_builder.stream_disk_mib * MIB,
        &nonce,
        &put,
    )?;
    Ok(nonce)
}

/// The store image plan and the stream disk the capture VM boots with: the
/// fill PUT, or all zeroes when the image stays empty. Failing to plan or to
/// write the PUT leaves the image empty: builds then send every input.
fn prepare_store_image(
    cfg: &Config,
    stream_path: &Path,
    work_dir: &Path,
) -> Result<(ImagePlan, Option<Nonce>, Option<String>), String> {
    let (plan, err) = match store_image::plan_for_capture(cfg) {
        Ok(p) => (p, None),
        Err(e) => (ImagePlan::default(), Some(format!("store image: {e}"))),
    };
    if !plan.names.is_empty() {
        match write_fill_put(cfg, &plan, stream_path, work_dir) {
            Ok(nonce) => return Ok((plan, Some(nonce), None)),
            Err(e) => {
                let _ = fs::remove_file(stream_path);
                eprintln!("orchard(snap): WARN: store image left empty: {e}");
                return zero_stream(cfg, stream_path).map(|()| {
                    (
                        ImagePlan::default(),
                        None,
                        Some(format!("store image: {e}")),
                    )
                });
            }
        }
    }
    zero_stream(cfg, stream_path).map(|()| (plan, None, err))
}

fn zero_stream(cfg: &Config, path: &Path) -> Result<(), String> {
    create_sparse_disk(path, cfg.external_builder.stream_disk_mib * MIB)
        .map_err(|e| format!("failed to create the stream disk placeholder: {e}"))
}

/// The capture child: boot, fill the store image, pre-warm, snapshot into
/// `tmp_snap` and write its `meta.json`. Runs inside the private namespace.
fn capture_vm(cfg: &Config, tmp_snap: &Path, debug: bool) -> Result<JsonValue, String> {
    let work_dir = create_secure_temp_dir(Some(&cfg.runtime_dir), "orchard-cap")
        .map_err(|e| format!("failed to create private capture dir: {e}"))?;
    // The capture disk sits in tmp_snap, on the same filesystem as the base disk
    // and disk-snap.raw, so reflinks stay instant and /run never holds a disk image.
    let disk_overlay = tmp_snap.join(".disk-capture.raw");
    // The snapshot's second disk, which every build replaces with its own.
    let stream_disk = tmp_snap.join(".stream-capture.raw");
    let console_log = work_dir.join("console.log");
    let res = capture_vm_in(
        cfg,
        tmp_snap,
        &work_dir,
        &disk_overlay,
        &stream_disk,
        &console_log,
        debug,
    );
    if res.is_err() {
        vmm::dump_console_tail(&console_log, 80);
    }
    let _ = fs::remove_file(&disk_overlay);
    let _ = fs::remove_file(&stream_disk);
    storage::make_writable_and_remove_all(&work_dir);
    res
}

/// One cold-booted capture VM with its passt, both in the capture namespace.
struct CaptureVm {
    ch: ManagedChild,
    _passt: ManagedChild,
    api_sock: PathBuf,
}

struct VmFiles<'a> {
    initrd: &'a Path,
    work_dir: &'a Path,
    disk: &'a Path,
    stream: &'a Path,
}

/// Boot a capture VM, once more if the guest stopped before its control
/// agent answered. The guest had received no command then, so the disks are
/// as before the first boot (the fill VM's s2 not yet written); a disk booted
/// and killed is what the second VM already boots from after the fill.
/// Returns the VM and the retries made.
fn boot_capture_vm(
    cfg: &Config,
    files: &VmFiles,
    tag: &str,
    console_log: &Path,
    debug: bool,
) -> Result<(CaptureVm, u32), String> {
    let (vm, retries) = boot_retrying(
        MAX_BOOT_RETRIES,
        || boot_capture_vm_once(cfg, files, tag, console_log, debug),
        |why| {
            eprintln!(
                "orchard(snap): WARN: {tag} guest stopped before its control agent answered ({why}); booting it once more"
            );
            vmm::dump_console_tail(console_log, 80);
            Ok(())
        },
    );
    Ok((vm?, retries))
}

fn boot_capture_vm_once(
    cfg: &Config,
    files: &VmFiles,
    tag: &str,
    console_log: &Path,
    debug: bool,
) -> Result<CaptureVm, BootError> {
    let passt_sock = files.work_dir.join(format!("p-{tag}.sock"));
    let api_sock = files.work_dir.join(format!("a-{tag}.sock"));
    let passt = vmm::start_passt_external(&cfg.tools.passt, &passt_sock, CTRL_PORT, debug)?;
    let mut ch = vmm::start_cloud_hypervisor_cold(
        cfg,
        &ChColdParams {
            api_sock: &api_sock,
            initrd_path: files.initrd,
            disk_path: files.disk,
            disk_is_qcow2: storage::is_qcow2(files.disk),
            second_disk: Some(files.stream),
            passt_sock: Some(&passt_sock),
            tap_iface: None,
            console_log,
            quiet_console: !debug,
            debug,
        },
    )?;
    wait_for_guest_ping(
        CTRL_PORT,
        &mut ch,
        Duration::from_secs(cfg.lifecycle.boot_timeout_sec.max(90)),
    )?;
    Ok(CaptureVm {
        ch,
        _passt: passt,
        api_sock,
    })
}

/// The first boot: unpack the fill PUT into s2. `orchard-store fill` ends by
/// having the host fsync the disk file, so the image is in the disk file once
/// it reports success; this VM, with everything the fill left in its page
/// caches, is then discarded and never snapshotted.
fn fill_store_image(
    cfg: &Config,
    files: &VmFiles,
    nonce: &Nonce,
    debug: bool,
) -> Result<u32, String> {
    let console_log = files.work_dir.join("console-fill.log");
    let res = boot_capture_vm(cfg, files, "fill", &console_log, debug).and_then(|(_vm, n)| {
        let cmd = format!("FFILL {}", stream::nonce_hex(nonce));
        let (rc, log) = run_framed_command(CTRL_PORT, &cmd, FILL_TIMEOUT)?;
        if debug || rc != 0 {
            eprint!("{log}");
        }
        if rc != 0 {
            return Err(format!("filling the store image failed (rc={rc})"));
        }
        Ok(n)
    });
    if res.is_err() {
        vmm::dump_console_tail(&console_log, 80);
    }
    res
}

fn capture_vm_in(
    cfg: &Config,
    tmp_snap: &Path,
    work_dir: &Path,
    disk_overlay: &Path,
    stream_disk: &Path,
    console_log: &Path,
    debug: bool,
) -> Result<JsonValue, String> {
    let t0 = Instant::now();
    let initrd_path = ch::prepare_combined_initrd(
        &cfg.tools.guest_base_initrd,
        &cfg.resolved_kc_path(),
        &cfg.initrd_cache_dir(),
    )
    .map_err(|e| format!("failed to prepare combined initrd: {e}"))?;
    storage::clone_disk_cow(&cfg.resolved_disk_path(), disk_overlay)
        .map_err(|e| format!("failed to clone base disk: {e}"))?;
    let (plan, fill_nonce, plan_err) = prepare_store_image(cfg, stream_disk, work_dir)?;
    let files = VmFiles {
        initrd: &initrd_path,
        work_dir,
        disk: disk_overlay,
        stream: stream_disk,
    };

    let mut fill_ms = 0;
    let mut boot_retries = 0;
    if let Some(nonce) = fill_nonce {
        eprintln!("orchard(snap): booting macOS VM to fill the store image...");
        let t = Instant::now();
        boot_retries += fill_store_image(cfg, &files, &nonce, debug)?;
        fill_ms = t.elapsed().as_millis() as u64;
        eprintln!(
            "orchard(snap): store image filled: {} paths, {} MiB in {:.2}s",
            plan.names.len(),
            plan.nar_bytes / MIB,
            fill_ms as f64 / 1000.0
        );
        fs::remove_file(stream_disk)
            .map_err(|e| format!("failed to remove the fill stream disk: {e}"))?;
        zero_stream(cfg, stream_disk)?;
    }

    eprintln!("orchard(snap): booting macOS VM to capture external-builder warm snapshot...");
    let t_boot = Instant::now();
    let (mut vm, snap_retries) = boot_capture_vm(cfg, &files, "snap", console_log, debug)?;
    boot_retries += snap_retries;
    let ready_ms = t_boot.elapsed().as_millis() as u64;
    eprintln!(
        "orchard(snap): guest orchard-ext-ctl ready in {:.2}s",
        ready_ms as f64 / 1000.0
    );

    let warm = guest_warm_store(CTRL_PORT, cfg.resources.cpus, &plan.roots, debug)?;
    let prewarm_meta = if warm.roots == 0 {
        PrewarmMeta::skipped(plan_err)
    } else {
        finish_prewarm(CTRL_PORT, &warm, debug)
    };
    if let Some(e) = &prewarm_meta.error {
        eprintln!("orchard(snap): WARN: dyld pre-warm degraded, snapshot kept: {e}");
    }
    // The agent serves one connection at a time: answering again proves
    // the FWARM/FCHECK children are gone before the snapshot.
    wait_for_guest_ping(CTRL_PORT, &mut vm.ch, Duration::from_secs(5))?;
    eprintln!("orchard(snap): pre-warm roots={}", warm.roots);

    thread::sleep(Duration::from_millis(50));
    ch::vm_pause(&vm.api_sock).map_err(|e| format!("vm.pause failed: {e}"))?;
    let dest_url = format!("file://{}/vm", tmp_snap.display());
    ch::vm_snapshot(&vm.api_sock, &dest_url).map_err(|e| format!("vm.snapshot failed: {e}"))?;
    make_snapshot_group_readable(tmp_snap)
        .map_err(|e| format!("failed to make snapshot group-readable: {e}"))?;
    let clone_method = storage::clone_disk_cow(disk_overlay, &tmp_snap.join("disk-snap.raw"))
        .map_err(|e| format!("failed to freeze disk snapshot: {e}"))?;
    drop(vm);

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fp = cfg.snapshot_fingerprint();
    let meta = snapshot_meta_json(&fp, epoch, &prewarm_meta, &plan);
    fs::write(tmp_snap.join("meta.json"), meta.to_string_pretty() + "\n")
        .map_err(|e| format!("failed to write meta.json: {e}"))?;

    Ok(JsonValue::object([
        ("fingerprint", JsonValue::from(fp)),
        ("ready_ms", JsonValue::from(ready_ms)),
        ("boot_retries", JsonValue::from(boot_retries)),
        (
            "capture_ms",
            JsonValue::from(t0.elapsed().as_millis() as u64),
        ),
        ("disk_clone_method", JsonValue::from(clone_method.as_str())),
        ("prewarm", prewarm_meta.to_json()),
        (
            "store_image",
            JsonValue::object([
                ("count", JsonValue::from(plan.names.len())),
                ("nar_bytes", JsonValue::from(plan.nar_bytes)),
                ("dropped_roots", JsonValue::from(plan.dropped_roots)),
                ("fill_ms", JsonValue::from(fill_ms)),
            ]),
        ),
    ]))
}

/// `orchard capture-vm <staging-dir> [--debug]`: the capture child. Prints the
/// capture summary as one JSON line on stdout.
pub fn run_capture_child(cfg: &Config, args: &[String]) -> i32 {
    let (dir, debug) = match args {
        [dir] => (dir, false),
        [dir, flag] if flag == "--debug" => (dir, true),
        _ => {
            eprintln!("usage: orchard {CHILD_COMMAND} <staging-dir> [--debug]");
            return 2;
        }
    };
    if let Err(e) = sys::enter_private_netns() {
        eprintln!(
            "orchard(snap): cannot isolate the capture VM in a private user+net namespace ({e}); \
             unprivileged user namespaces must be enabled for the daemon user"
        );
        return 1;
    }
    match capture_vm(cfg, Path::new(dir), debug) {
        Ok(info) => {
            println!("{}", info.to_string_compact());
            0
        }
        Err(e) => {
            eprintln!("orchard(snap): {e}");
            1
        }
    }
}

fn run_child(cfg: &Config, tmp_snap: &Path, debug: bool) -> Result<JsonValue, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot locate the orchard binary: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("--config")
        .arg(&cfg.config_path)
        .arg(CHILD_COMMAND)
        .arg(tmp_snap);
    if debug {
        cmd.arg("--debug");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    sys::configure_child_isolation(&mut cmd, false);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to start the capture VM process: {e}"))?;
    if !out.status.success() {
        return Err(format!("the capture VM process failed ({})", out.status));
    }
    json::parse(String::from_utf8_lossy(&out.stdout).trim())
        .map_err(|e| format!("bad capture VM summary: {e}"))
}

/// Remove the `<snapshot_dir>.tmp.<pid>` staging directories of captures that
/// died before cleaning up (each can hold a multi-GiB stream disk). Only
/// directories, never links, owned by this user and not the current
/// process's; captures are serialised, so no other one is in progress.
fn remove_stale_capture_dirs(snap_dir: &Path) {
    let (Some(parent), Some(name)) = (snap_dir.parent(), snap_dir.file_name()) else {
        return;
    };
    let prefix = format!("{}.tmp.", name.to_string_lossy());
    let own = sys::current_pid().to_string();
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name.to_str().and_then(|n| n.strip_prefix(&prefix)) else {
            continue;
        };
        if pid.is_empty() || !pid.bytes().all(|c| c.is_ascii_digit()) || pid == own {
            continue;
        }
        let path = entry.path();
        let ours = fs::symlink_metadata(&path)
            .is_ok_and(|m| m.is_dir() && m.uid() == sys::effective_uid());
        if ours {
            eprintln!(
                "orchard(snap): removing stale capture directory {}",
                path.display()
            );
            storage::make_writable_and_remove_all(&path);
        }
    }
}

/// Capture a warm Cloud Hypervisor snapshot for `external-builder` mode
/// (`vm.pause` + `vm.snapshot` in the capture child) and replace the current
/// one atomically under an exclusive `flock`.
pub fn capture_external_snapshot(cfg: &Config, debug: bool) -> Result<JsonValue, String> {
    capture_external_snapshot_with_swap_hook(cfg, debug, || ())
}

/// Variant of `capture_external_snapshot` allowing `orchard daemon` to pause new
/// `acquire_slot` requests right before taking the exclusive snapshot swap lock
/// so active builds drain cleanly without starving `LOCK_EX`.
pub fn capture_external_snapshot_with_swap_hook<G, F>(
    cfg: &Config,
    debug: bool,
    on_before_swap: F,
) -> Result<JsonValue, String>
where
    F: FnOnce() -> G,
{
    let t0 = Instant::now();
    let snap_dir = &cfg.external_builder.snapshot_dir;
    if let Some(parent) = snap_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    remove_stale_capture_dirs(snap_dir);
    let pid = sys::current_pid();
    let tmp_snap = PathBuf::from(format!("{}.tmp.{pid}", snap_dir.display()));
    storage::make_writable_and_remove_all(&tmp_snap);
    fs::create_dir_all(tmp_snap.join("vm"))
        .map_err(|e| format!("failed to create {}: {e}", tmp_snap.display()))?;

    let fp = cfg.snapshot_fingerprint();
    let result = run_child(cfg, &tmp_snap, debug).and_then(|info| {
        // The child loads the config file again; one rewritten since this
        // process started would describe a different snapshot.
        if info.get_str("fingerprint") != Some(fp.as_str()) {
            return Err(format!(
                "the capture VM process used another configuration (fingerprint {:?}, expected {fp:?})",
                info.get_str("fingerprint")
            ));
        }
        swap_into_place(snap_dir, &tmp_snap, pid, on_before_swap)?;
        Ok(info)
    });
    let mut info = match result {
        Ok(info) => info,
        Err(e) => {
            storage::make_writable_and_remove_all(&tmp_snap);
            return Err(e);
        }
    };
    let total_ms = t0.elapsed().as_millis() as u64;
    eprintln!(
        "orchard(snap): warm snapshot saved at {} (disk={}, total={:.2}s)",
        snap_dir.display(),
        info.get_str("disk_clone_method").unwrap_or("?"),
        total_ms as f64 / 1000.0
    );
    if let Some(obj) = info.as_object_mut() {
        obj.insert(
            "snapshot_dir".into(),
            JsonValue::from(snap_dir.to_string_lossy().as_ref()),
        );
        obj.insert("total_ms".into(), JsonValue::from(total_ms));
    }
    Ok(info)
}

fn swap_into_place<G, F>(
    snap_dir: &Path,
    tmp_snap: &Path,
    pid: i32,
    on_before_swap: F,
) -> Result<(), String>
where
    F: FnOnce() -> G,
{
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
    if let Err(e) = fs::rename(tmp_snap, snap_dir) {
        if old_snap.exists() {
            let _ = fs::rename(&old_snap, snap_dir);
        }
        return Err(format!("failed to swap new snapshot into place: {e}"));
    }
    if old_snap.exists() {
        storage::make_writable_and_remove_all(&old_snap);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::os::unix::fs::symlink;

    #[test]
    fn stale_capture_staging_dirs_are_removed_without_following_links() {
        let base = std::env::temp_dir().join(format!("orchard-stale-{}", sys::current_pid()));
        storage::make_writable_and_remove_all(&base);
        let outside = base.join("outside");
        fs::create_dir_all(outside.join("keep")).unwrap();
        let snap = base.join("snap");
        let own = format!("snap.tmp.{}", sys::current_pid());
        for d in [
            "snap",
            "snap.tmp.123",
            "snap.tmp.123x",
            "snapX.tmp.7",
            own.as_str(),
        ] {
            fs::create_dir_all(base.join(d).join("vm")).unwrap();
        }
        fs::write(base.join("snap.tmp.123/.stream-capture.raw"), b"x").unwrap();
        symlink(&outside, base.join("snap.tmp.456")).unwrap();
        symlink(&outside, base.join("snap.tmp.123/vm/out")).unwrap();

        remove_stale_capture_dirs(&snap);

        let left: BTreeSet<String> = fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        let want: BTreeSet<String> = [
            "outside",
            "snap",
            "snap.tmp.123x",
            "snapX.tmp.7",
            "snap.tmp.456",
            own.as_str(),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(left, want);
        assert!(outside.join("keep").is_dir(), "a link was followed");
        storage::make_writable_and_remove_all(&base);
    }
}

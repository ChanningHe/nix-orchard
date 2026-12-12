//! Unified `orchard daemon`: systemd `sd_notify` + watchdog heartbeats,
//! Unix control socket RPC server, `ssh-ng` (persistent & ephemeral TCP proxy)
//! lifecycle manager, and `external-builder` concurrency & telemetry coordinator.

use crate::auto_refresh::{self, Facts, Policy};
use crate::capture;
use crate::ch;
use crate::config::{Backend, Config, LifecycleMode, Mode, NetMode, StorageMode};
use crate::external_builder;
use crate::fetch;
use crate::json::JsonValue;
use crate::prewarm;
use crate::provision;
use crate::rpc;
use crate::storage;
use crate::store_image;
use crate::sys::{self, FileLock};
use crate::vmm::{self, ChColdParams, ManagedChild};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_RECENT_BUILDS: usize = 20;
const AUTO_REFRESH_TICK: Duration = Duration::from_secs(5);

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
struct ActiveSlot {
    pid: i32,
    started_epoch: u64,
}

#[derive(Debug, Clone)]
struct BuildRecord {
    job_id: String,
    finished_epoch: u64,
    rc: i32,
    restore_ms: u64,
    total_ms: u64,
    mode: String,
    panicked: bool,
    put_bytes: u64,
    image_miss_bytes: u64,
    /// `created_epoch` of the snapshot the build restored; 0 on a cold boot.
    snapshot_epoch: u64,
    /// Cold boots made again after the guest stopped before its agent answered.
    boot_retries: u64,
    /// `ExternalCoordinator::released` once this build was released.
    seq: u64,
}

struct ExternalCoordinator {
    max_slots: usize,
    snapshotting: bool,
    active: BTreeMap<String, ActiveSlot>,
    recent: VecDeque<BuildRecord>,
    /// Epoch of the last slot taken or given back (the daemon's start before any).
    last_activity: u64,
    released: u64,
}

impl ExternalCoordinator {
    fn new(max_slots: usize) -> Self {
        Self {
            max_slots: max_slots.max(1),
            snapshotting: false,
            active: BTreeMap::new(),
            recent: VecDeque::with_capacity(MAX_RECENT_BUILDS),
            last_activity: now_epoch(),
            released: 0,
        }
    }

    fn reap_dead_slots(&mut self) {
        let dead: Vec<String> = self
            .active
            .iter()
            .filter(|(_, s)| s.pid > 0 && !sys::process_alive(s.pid))
            .map(|(k, _)| k.clone())
            .collect();
        for k in dead {
            eprintln!("orchard(daemon): reclaiming stale build slot for exited job '{k}'");
            self.active.remove(&k);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmState {
    Stopped,
    Starting,
    Running,
    Draining,
    Failed,
}

impl VmState {
    fn as_str(&self) -> &'static str {
        match self {
            VmState::Stopped => "stopped",
            VmState::Starting => "starting",
            VmState::Running => "running",
            VmState::Draining => "draining",
            VmState::Failed => "failed",
        }
    }
}

struct ReplySlot<T> {
    val: Mutex<Option<T>>,
    cv: Condvar,
}

impl<T> ReplySlot<T> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            val: Mutex::new(None),
            cv: Condvar::new(),
        })
    }

    fn send(&self, value: T) {
        let mut guard = self.val.lock().unwrap();
        *guard = Some(value);
        self.cv.notify_one();
    }

    fn recv(&self) -> T {
        let mut guard = self.val.lock().unwrap();
        while guard.is_none() {
            guard = self.cv.wait(guard).unwrap();
        }
        guard.take().unwrap()
    }
}

enum SshSupCmd {
    Wake {
        reply: Arc<ReplySlot<Result<(), String>>>,
    },
    Teardown {
        reason: String,
        force: bool,
        wipe_overlays: bool,
        reply: Arc<ReplySlot<Result<(), String>>>,
    },
    CaptureSnapshot {
        reply: Arc<ReplySlot<Result<JsonValue, String>>>,
    },
    Shutdown {
        reply: Arc<ReplySlot<()>>,
    },
}

struct SshCmdQueue {
    queue: Mutex<VecDeque<SshSupCmd>>,
    cv: Condvar,
}

impl SshCmdQueue {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
        }
    }

    fn push(&self, cmd: SshSupCmd) {
        let mut q = self.queue.lock().unwrap();
        q.push_back(cmd);
        self.cv.notify_one();
    }

    fn pop_wait(&self, timeout: Duration) -> Option<SshSupCmd> {
        let mut q = self.queue.lock().unwrap();
        if let Some(cmd) = q.pop_front() {
            return Some(cmd);
        }
        let (mut guard, _) = self.cv.wait_timeout(q, timeout).unwrap();
        guard.pop_front()
    }
}

struct SnapshotBusyGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> SnapshotBusyGuard<'a> {
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self { flag })
    }
}

impl Drop for SnapshotBusyGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

struct ExtSwapGuard {
    state: Arc<DaemonState>,
}

impl Drop for ExtSwapGuard {
    fn drop(&mut self) {
        let mut ext = self.state.ext.lock().unwrap();
        ext.snapshotting = false;
        self.state.ext_cv.notify_all();
    }
}

struct RunningVm {
    ch_or_qemu: ManagedChild,
    _passt: Option<ManagedChild>,
    api_sock: PathBuf,
    passt_sock: PathBuf,
}

impl RunningVm {
    fn pid(&self) -> u32 {
        self.ch_or_qemu.pid()
    }

    fn is_alive(&mut self) -> bool {
        self.ch_or_qemu.is_alive()
    }

    fn stop(mut self) {
        if self.api_sock.exists() {
            let _ = ch::vm_shutdown(&self.api_sock);
        }
        self.ch_or_qemu.terminate_graceful(Duration::from_secs(6));
        if let Some(mut p) = self._passt.take() {
            p.terminate_graceful(Duration::from_secs(2));
        }
        let _ = fs::remove_file(&self.api_sock);
        let _ = fs::remove_file(&self.passt_sock);
    }
}

struct SshVmManager {
    state: VmState,
    vm: Option<RunningVm>,
    active_conns: usize,
    idle_deadline: Option<Instant>,
    last_wake_ms: Option<u64>,
    last_wake_source: Option<String>,
    paused_for_snapshot: bool,
}

impl SshVmManager {
    fn new() -> Self {
        Self {
            state: VmState::Stopped,
            vm: None,
            active_conns: 0,
            idle_deadline: None,
            last_wake_ms: None,
            last_wake_source: None,
            paused_for_snapshot: false,
        }
    }
}

#[derive(Debug, Clone)]
struct ProvisionStatus {
    phase: String,
    detail: String,
    error: Option<String>,
    artifacts_ready: bool,
    ready: bool,
}

impl ProvisionStatus {
    fn new() -> Self {
        Self {
            phase: "starting".to_string(),
            detail: "initializing artifacts".to_string(),
            error: None,
            artifacts_ready: false,
            ready: false,
        }
    }
}

struct DaemonState {
    cfg: Config,
    started_at: Instant,
    prov: Mutex<ProvisionStatus>,
    prov_cv: Condvar,
    ext: Mutex<ExternalCoordinator>,
    ext_cv: Condvar,
    ssh_vm: Mutex<SshVmManager>,
    ssh_cv: Condvar,
    ssh_cmds: SshCmdQueue,
    snapshot_in_progress: AtomicBool,
    prewarm_history: Mutex<()>,
}

impl DaemonState {
    fn new(cfg: Config) -> Self {
        let max_slots = cfg.external_builder.max_concurrent_vms;
        Self {
            cfg,
            started_at: Instant::now(),
            prov: Mutex::new(ProvisionStatus::new()),
            prov_cv: Condvar::new(),
            ext: Mutex::new(ExternalCoordinator::new(max_slots)),
            ext_cv: Condvar::new(),
            ssh_vm: Mutex::new(SshVmManager::new()),
            ssh_cv: Condvar::new(),
            ssh_cmds: SshCmdQueue::new(),
            snapshot_in_progress: AtomicBool::new(false),
            prewarm_history: Mutex::new(()),
        }
    }

    /// Builds only submit names through this RPC; the history file is written
    /// by the daemon alone (see `prewarm::record_build`).
    fn record_build_inputs(&self, names: &[JsonValue]) {
        let names: Vec<&str> = names.iter().filter_map(|n| n.as_str()).collect();
        let _guard = self.prewarm_history.lock().unwrap();
        if let Err(e) = prewarm::record_build(&self.cfg.state_dir, &names) {
            eprintln!("orchard(daemon): WARN: {e}");
        }
    }

    fn set_provision(&self, phase: &str, detail: &str) {
        {
            let mut p = self.prov.lock().unwrap();
            p.phase = phase.to_string();
            p.detail = detail.to_string();
            p.error = None;
        }
        self.prov_cv.notify_all();
        let _ = sys::sd_notify(&format!("STATUS=nix-orchard ({phase}): {detail}"));
    }

    fn mark_artifacts_ready(&self) {
        {
            let mut p = self.prov.lock().unwrap();
            p.artifacts_ready = true;
        }
        self.prov_cv.notify_all();
    }

    fn mark_provision_ready(&self) {
        {
            let mut p = self.prov.lock().unwrap();
            p.phase = "ready".to_string();
            p.detail = "ready".to_string();
            p.error = None;
            p.artifacts_ready = true;
            p.ready = true;
        }
        self.prov_cv.notify_all();
        self.ext_cv.notify_all();
        self.ssh_cv.notify_all();
        let _ = sys::sd_notify(&format!(
            "STATUS=nix-orchard daemon ready ({})",
            self.cfg.mode.as_str()
        ));
    }

    fn mark_provision_failed(&self, err: String) {
        eprintln!("orchard(daemon): provisioning failed: {err}");
        {
            let mut p = self.prov.lock().unwrap();
            p.phase = "failed".to_string();
            p.detail = err.clone();
            p.error = Some(err.clone());
            p.ready = false;
        }
        self.prov_cv.notify_all();
        self.ext_cv.notify_all();
        self.ssh_cv.notify_all();
        let _ = sys::sd_notify(&format!("STATUS=nix-orchard provisioning failed: {err}"));
    }

    fn is_ready(&self) -> bool {
        self.prov.lock().unwrap().ready
    }

    fn wait_until_artifacts_ready(&self) -> Result<(), String> {
        let mut p = self.prov.lock().unwrap();
        loop {
            if p.artifacts_ready {
                return Ok(());
            }
            if let Some(err) = &p.error {
                return Err(format!("daemon provisioning failed: {err}"));
            }
            if sys::shutdown_requested() {
                return Err("daemon shutting down".into());
            }
            let (guard, _) = self
                .prov_cv
                .wait_timeout(p, Duration::from_millis(200))
                .unwrap();
            p = guard;
        }
    }

    fn wait_until_ready(&self) -> Result<(), String> {
        let mut p = self.prov.lock().unwrap();
        loop {
            if p.ready {
                return Ok(());
            }
            if let Some(err) = &p.error {
                return Err(format!("daemon provisioning failed: {err}"));
            }
            if sys::shutdown_requested() {
                return Err("daemon shutting down".into());
            }
            let (guard, _) = self
                .prov_cv
                .wait_timeout(p, Duration::from_millis(200))
                .unwrap();
            p = guard;
        }
    }

    fn send_ssh_wake(&self) -> Result<(), String> {
        let reply = ReplySlot::new();
        self.ssh_cmds.push(SshSupCmd::Wake {
            reply: Arc::clone(&reply),
        });
        reply.recv()
    }

    fn send_ssh_teardown(
        &self,
        reason: impl Into<String>,
        force: bool,
        wipe_overlays: bool,
    ) -> Result<(), String> {
        let reply = ReplySlot::new();
        self.ssh_cmds.push(SshSupCmd::Teardown {
            reason: reason.into(),
            force,
            wipe_overlays,
            reply: Arc::clone(&reply),
        });
        reply.recv()
    }

    fn send_ssh_capture_snapshot(&self) -> Result<JsonValue, String> {
        let reply = ReplySlot::new();
        self.ssh_cmds.push(SshSupCmd::CaptureSnapshot {
            reply: Arc::clone(&reply),
        });
        reply.recv()
    }

    fn send_ssh_shutdown(&self) {
        let reply = ReplySlot::new();
        self.ssh_cmds.push(SshSupCmd::Shutdown {
            reply: Arc::clone(&reply),
        });
        reply.recv()
    }

    fn ssh_snapshot_ready(&self) -> bool {
        if self.cfg.backend != Backend::CloudHypervisor || !self.cfg.lifecycle.snapshot_enable {
            return false;
        }
        let snap = self.cfg.ssh_snapshot_dir();
        let meta_ok = fs::read_to_string(snap.join("meta"))
            .map(|s| s.trim() == self.cfg.snapshot_fingerprint())
            .unwrap_or(false);
        let has_disk = snap.join("disk-snap.raw").is_file() || snap.join("disk-snap.qcow2").is_file();
        meta_ok && snap.join("vm/config.json").is_file() && has_disk
    }

    fn write_proxy_state_file(&self) {
        if self.cfg.mode != Mode::SshNg || self.cfg.lifecycle.mode != LifecycleMode::Ephemeral {
            return;
        }
        let path = self.cfg.runtime_dir.join("proxy-state.json");
        let _ = fs::create_dir_all(&self.cfg.runtime_dir);
        let mut mgr = self.ssh_vm.lock().unwrap();
        let vm_pid = mgr.vm.as_mut().and_then(|v| {
            if v.is_alive() {
                Some(v.pid())
            } else {
                None
            }
        });
        let idle_rem = if mgr.state == VmState::Running && mgr.active_conns == 0 {
            mgr.idle_deadline
                .map(|d| d.saturating_duration_since(Instant::now()).as_secs())
        } else {
            None
        };
        let payload = JsonValue::object([
            ("lifecycle", JsonValue::from("ephemeral")),
            ("state", JsonValue::from(mgr.state.as_str())),
            ("active_connections", JsonValue::from(mgr.active_conns)),
            ("vm_pid", JsonValue::from(vm_pid)),
            (
                "listen",
                JsonValue::from(format!(
                    "{}:{}",
                    self.cfg.networking.ssh_bind, self.cfg.networking.ssh_port
                )),
            ),
            (
                "internal",
                JsonValue::from(format!("127.0.0.1:{}", self.cfg.lifecycle.internal_ssh_port)),
            ),
            ("idle_timeout_sec", JsonValue::from(self.cfg.lifecycle.idle_timeout_sec)),
            ("idle_remaining_sec", JsonValue::from(idle_rem)),
            ("warm_snapshot_ready", JsonValue::from(self.ssh_snapshot_ready())),
            ("last_wake_ms", JsonValue::from(mgr.last_wake_ms)),
            (
                "last_wake_source",
                JsonValue::from(mgr.last_wake_source.as_deref()),
            ),
        ]);
        drop(mgr);
        let tmp = path.with_extension(format!("json.tmp.{}", sys::current_pid()));
        if fs::write(&tmp, payload.to_string_pretty() + "\n").is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }

    /// Launch the `ssh-ng` VM. MUST only be called from the single long-lived
    /// SSH VM supervisor thread so `PR_SET_PDEATHSIG(SIGKILL)` remains bound to
    /// the daemon's lifetime rather than a short-lived client/RPC thread.
    fn launch_ssh_vm_on_sup(
        &self,
        ssh_bind: &str,
        ssh_port: u16,
        allow_restore: bool,
    ) -> Result<(RunningVm, &'static str), String> {
        let api_sock = self.cfg.runtime_dir.join("ch-api.sock");
        let passt_sock = self.cfg.runtime_dir.join("passt.sock");
        let _ = fs::create_dir_all(&self.cfg.runtime_dir);
        let _ = fs::create_dir_all(&self.cfg.state_dir);

        if self.cfg.backend == Backend::Qemu {
            let initrd = ch::prepare_combined_initrd(
                &self.cfg.tools.guest_base_initrd,
                &self.cfg.resolved_kc_path(),
                &self.cfg.initrd_cache_dir(),
            )
            .map_err(|e| format!("failed to prepare initrd: {e}"))?;
            let proc = vmm::start_qemu_cold(
                &self.cfg,
                &initrd,
                ssh_bind,
                ssh_port,
                &self.cfg.console_log_file,
            )?;
            return Ok((
                RunningVm {
                    ch_or_qemu: proc,
                    _passt: None,
                    api_sock,
                    passt_sock,
                },
                "cold-boot",
            ));
        }

        let raw_overlay = self.cfg.state_dir.join("disk-overlay.raw");
        let qcow2_overlay = self.cfg.state_dir.join("disk-overlay.qcow2");
        let snap_dir = self.cfg.ssh_snapshot_dir();

        if allow_restore && self.cfg.storage.mode == StorageMode::Overlay && self.ssh_snapshot_ready()
        {
            let _ = fs::remove_file(&raw_overlay);
            let _ = fs::remove_file(&qcow2_overlay);
            let snap_raw = snap_dir.join("disk-snap.raw");
            let snap_qcow2 = snap_dir.join("disk-snap.qcow2");
            let active_overlay = if snap_raw.is_file() {
                storage::clone_disk_cow(&snap_raw, &raw_overlay)
                    .map_err(|e| format!("failed to clone snapshot disk: {e}"))?;
                raw_overlay.clone()
            } else {
                storage::clone_disk_cow(&snap_qcow2, &qcow2_overlay)
                    .map_err(|e| format!("failed to clone snapshot qcow2: {e}"))?;
                qcow2_overlay.clone()
            };

            let passt = if self.cfg.networking.mode == NetMode::User {
                Some(vmm::start_passt_ssh(
                    &self.cfg.tools.passt,
                    &passt_sock,
                    ssh_bind,
                    ssh_port,
                    &self.cfg.networking.extra_host_forwards,
                    false,
                )?)
            } else {
                None
            };

            let snap_view = self.cfg.runtime_dir.join("ssh-snap-view");
            ch::create_snap_view(
                &snap_dir,
                &snap_view,
                &active_overlay,
                None,
                &passt_sock,
                &self.cfg.console_log_file,
            )
            .map_err(|e| format!("failed to create ssh snap view: {e}"))?;

            let rmode = self.cfg.lifecycle.restore_mode.resolve();
            let (ch_proc, _) = vmm::start_cloud_hypervisor_restore(
                &self.cfg,
                &api_sock,
                &snap_view,
                rmode,
                false,
            )?;
            return Ok((
                RunningVm {
                    ch_or_qemu: ch_proc,
                    _passt: passt,
                    api_sock,
                    passt_sock,
                },
                "warm-snapshot",
            ));
        }

        // Cold boot path
        let base_disk = self.cfg.resolved_disk_path();
        let (active_disk, is_qcow2) = match self.cfg.storage.mode {
            StorageMode::Overlay => {
                if raw_overlay.is_file() {
                    (raw_overlay, false)
                } else if qcow2_overlay.is_file() {
                    (qcow2_overlay, true)
                } else if !storage::is_qcow2(&base_disk)
                    && sys::reflink_file(&base_disk, &raw_overlay).is_ok()
                {
                    (raw_overlay, false)
                } else {
                    storage::create_qcow2_v3_overlay(&base_disk, &qcow2_overlay)
                        .map_err(|e| format!("failed to create qcow2 overlay: {e}"))?;
                    (qcow2_overlay, true)
                }
            }
            StorageMode::Direct => {
                let q = storage::is_qcow2(&base_disk);
                (base_disk, q)
            }
        };

        let extra_store = if self.cfg.storage.extra_store_disk_gib > 0 {
            let p = self.cfg.state_dir.join("nix-store.raw");
            storage::ensure_sparse_disk(&p, self.cfg.storage.extra_store_disk_gib)
                .map_err(|e| format!("failed to create extra store disk: {e}"))?;
            Some(p)
        } else {
            None
        };

        let initrd = ch::prepare_combined_initrd(
            &self.cfg.tools.guest_base_initrd,
            &self.cfg.resolved_kc_path(),
            &self.cfg.initrd_cache_dir(),
        )
        .map_err(|e| format!("failed to prepare combined initrd: {e}"))?;

        let (passt, passt_path, tap_iface) = match self.cfg.networking.mode {
            NetMode::User => {
                let p = vmm::start_passt_ssh(
                    &self.cfg.tools.passt,
                    &passt_sock,
                    ssh_bind,
                    ssh_port,
                    &self.cfg.networking.extra_host_forwards,
                    false,
                )?;
                (Some(p), Some(passt_sock.as_path()), None)
            }
            NetMode::Tap => (None, None, Some(self.cfg.networking.tap_interface.as_str())),
        };

        let ch_proc = vmm::start_cloud_hypervisor_cold(
            &self.cfg,
            &ChColdParams {
                api_sock: &api_sock,
                initrd_path: &initrd,
                disk_path: &active_disk,
                disk_is_qcow2: is_qcow2,
                second_disk: extra_store.as_deref(),
                passt_sock: passt_path,
                tap_iface,
                console_log: &self.cfg.console_log_file,
                quiet_console: false,
                debug: false,
            },
        )?;

        Ok((
            RunningVm {
                ch_or_qemu: ch_proc,
                _passt: passt,
                api_sock,
                passt_sock,
            },
            "cold-boot",
        ))
    }

    fn ensure_ephemeral_vm_running_on_sup(&self) -> Result<(), String> {
        {
            let mut mgr = self.ssh_vm.lock().unwrap();
            mgr.idle_deadline = None;
            if mgr.state == VmState::Running
                && mgr.vm.as_mut().map(|v| v.is_alive()).unwrap_or(false)
            {
                drop(mgr);
                self.write_proxy_state_file();
                return Ok(());
            }
            mgr.state = VmState::Starting;
        }
        self.write_proxy_state_file();

        let t0 = Instant::now();
        let internal_port = self.cfg.lifecycle.internal_ssh_port;
        let (mut vm, source) = match self.launch_ssh_vm_on_sup("127.0.0.1", internal_port, true) {
            Ok(v) => v,
            Err(e) => {
                {
                    let mut mgr = self.ssh_vm.lock().unwrap();
                    mgr.state = VmState::Failed;
                }
                self.write_proxy_state_file();
                return Err(e);
            }
        };
        eprintln!(
            "orchard(daemon): waking ephemeral macOS VM ({source}) on 127.0.0.1:{internal_port}"
        );

        let deadline = t0 + Duration::from_secs(self.cfg.lifecycle.boot_timeout_sec);
        let addr_str = format!("127.0.0.1:{internal_port}");
        let mut ready = false;
        while Instant::now() < deadline {
            if sys::shutdown_requested() {
                vm.stop();
                wipe_ephemeral_overlays(&self.cfg);
                {
                    let mut mgr = self.ssh_vm.lock().unwrap();
                    mgr.state = VmState::Stopped;
                }
                self.write_proxy_state_file();
                return Err("daemon shutting down while waking VM".into());
            }
            if !vm.is_alive() {
                vm.stop();
                let mut mgr = self.ssh_vm.lock().unwrap();
                mgr.state = VmState::Failed;
                drop(mgr);
                self.write_proxy_state_file();
                return Err("VM exited prematurely while waking".into());
            }
            if probe_ssh_banner(&addr_str) {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }

        if !ready {
            vm.stop();
            wipe_ephemeral_overlays(&self.cfg);
            let mut mgr = self.ssh_vm.lock().unwrap();
            mgr.state = VmState::Failed;
            drop(mgr);
            self.write_proxy_state_file();
            return Err(format!(
                "timed out after {}s waiting for guest sshd",
                self.cfg.lifecycle.boot_timeout_sec
            ));
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        if source == "warm-snapshot" && self.cfg.lifecycle.sync_clock_on_wake {
            sync_guest_clock(&self.cfg, internal_port);
        }

        {
            let mut mgr = self.ssh_vm.lock().unwrap();
            mgr.vm = Some(vm);
            mgr.state = VmState::Running;
            mgr.last_wake_ms = Some(elapsed_ms);
            mgr.last_wake_source = Some(source.to_string());
        }
        self.write_proxy_state_file();
        eprintln!("orchard(daemon): ephemeral macOS VM ready in {elapsed_ms} ms ({source})");
        Ok(())
    }

    fn teardown_ssh_vm_on_sup(
        &self,
        reason: &str,
        force: bool,
        wipe_overlays: bool,
    ) -> Result<(), String> {
        let vm_opt = {
            let mut mgr = self.ssh_vm.lock().unwrap();
            if !force && mgr.active_conns > 0 {
                return Err(format!(
                    "refusing to sleep with {} active SSH connection(s); pass --force to override",
                    mgr.active_conns
                ));
            }
            mgr.idle_deadline = None;
            if mgr.vm.is_none() {
                mgr.state = VmState::Stopped;
                None
            } else {
                mgr.state = VmState::Draining;
                mgr.vm.take()
            }
        };
        if let Some(vm) = vm_opt {
            eprintln!("orchard(daemon): stopping macOS VM ({reason}, pid={})", vm.pid());
            vm.stop();
        }
        if wipe_overlays {
            wipe_ephemeral_overlays(&self.cfg);
        }
        {
            let mut mgr = self.ssh_vm.lock().unwrap();
            mgr.state = VmState::Stopped;
            self.ssh_cv.notify_all();
        }
        self.write_proxy_state_file();
        Ok(())
    }

    fn capture_ssh_snapshot_on_sup(&self) -> Result<JsonValue, String> {
        if self.cfg.backend != Backend::CloudHypervisor {
            return Err("warm snapshot requires backend = 'cloud-hypervisor'".into());
        }

        // Check SSH private key readability up-front with an actionable error
        let ssh_key = self.cfg.effective_ssh_key();
        if let Err(e) = fs::File::open(&ssh_key) {
            return Err(format!(
                "SSH private key {} is not readable ({e}); ensure privateKeyFile is owned by or readable by the 'nix-orchard' user",
                ssh_key.display()
            ));
        }

        // Safely drain active SSH connections first
        {
            let mut mgr = self.ssh_vm.lock().unwrap();
            mgr.paused_for_snapshot = true;
            if mgr.active_conns > 0 {
                mgr.state = VmState::Draining;
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            while mgr.active_conns > 0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    mgr.paused_for_snapshot = false;
                    self.ssh_cv.notify_all();
                    return Err(
                        "timed out waiting for active SSH connections to drain before snapshot"
                            .into(),
                    );
                }
                let (guard, _) = self.ssh_cv.wait_timeout(mgr, rem).unwrap();
                mgr = guard;
            }
        }

        let _ = self.teardown_ssh_vm_on_sup("preparing warm snapshot", true, true);

        let snap_dir = self.cfg.ssh_snapshot_dir();
        let pid = sys::current_pid();
        let tmp_snap = PathBuf::from(format!("{}.tmp.{pid}", snap_dir.display()));

        let res = (|| -> Result<JsonValue, String> {
            let t0 = Instant::now();
            let port = self.cfg.lifecycle.internal_ssh_port;
            let (mut vm, _) = self.launch_ssh_vm_on_sup("127.0.0.1", port, false)?;

            let deadline = t0 + Duration::from_secs(self.cfg.lifecycle.boot_timeout_sec.max(120));
            let mut synced = false;
            while Instant::now() < deadline {
                if sys::shutdown_requested() {
                    vm.stop();
                    return Err("daemon shutting down during snapshot capture".into());
                }
                if !vm.is_alive() {
                    vm.stop();
                    return Err("VM exited prematurely before SSH became ready for snapshot".into());
                }
                if vm.api_sock.exists() && run_ssh_sync(&self.cfg, &ssh_key, port) {
                    synced = true;
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
            if !synced {
                vm.stop();
                return Err("timed out waiting for macOS sshd sync during snapshot capture".into());
            }

            storage::make_writable_and_remove_all(&tmp_snap);
            fs::create_dir_all(tmp_snap.join("vm"))
                .map_err(|e| format!("failed to create {}: {e}", tmp_snap.display()))?;

            if let Err(e) = ch::vm_pause(&vm.api_sock) {
                vm.stop();
                return Err(format!("vm.pause failed: {e}"));
            }
            let dest_url = format!("file://{}/vm", tmp_snap.display());
            if let Err(e) = ch::vm_snapshot(&vm.api_sock, &dest_url) {
                vm.stop();
                return Err(format!("vm.snapshot failed: {e}"));
            }

            let raw_overlay = self.cfg.state_dir.join("disk-overlay.raw");
            let qcow2_overlay = self.cfg.state_dir.join("disk-overlay.qcow2");
            let freeze_res = if raw_overlay.is_file() {
                storage::clone_disk_cow(&raw_overlay, &tmp_snap.join("disk-snap.raw"))
                    .map_err(|e| format!("failed to freeze disk-snap.raw: {e}"))
            } else if qcow2_overlay.is_file() {
                storage::clone_disk_cow(&qcow2_overlay, &tmp_snap.join("disk-snap.qcow2"))
                    .map_err(|e| format!("failed to freeze disk-snap.qcow2: {e}"))
            } else {
                Err("overlay disk not found in state_dir".into())
            };
            if let Err(e) = freeze_res {
                vm.stop();
                return Err(e);
            }

            let fp = self.cfg.snapshot_fingerprint();
            fs::write(tmp_snap.join("meta"), format!("{fp}\n"))
                .map_err(|e| format!("failed to write meta: {e}"))?;
            let meta_json = JsonValue::object([
                ("version", JsonValue::from(2)),
                ("fingerprint", JsonValue::from(fp.as_str())),
                ("created_epoch", JsonValue::from(now_epoch())),
            ]);
            fs::write(tmp_snap.join("meta.json"), meta_json.to_string_pretty() + "\n")
                .map_err(|e| format!("failed to write meta.json: {e}"))?;

            vm.stop();
            wipe_ephemeral_overlays(&self.cfg);

            let lock_path = external_builder::snapshot_lock_path(&snap_dir);
            let _ = sys::ensure_readable_lock_file(&lock_path);
            let _ex_lock = FileLock::lock_exclusive(&lock_path)
                .map_err(|e| format!("failed to lock snapshot dir: {e}"))?;

            // Atomic backup-then-swap matching capture_external_snapshot
            let old_snap = PathBuf::from(format!("{}.old.{pid}", snap_dir.display()));
            if old_snap.exists() {
                storage::make_writable_and_remove_all(&old_snap);
            }
            if snap_dir.exists() {
                fs::rename(&snap_dir, &old_snap)
                    .map_err(|e| format!("failed to move previous snapshot aside: {e}"))?;
            }
            if let Err(e) = fs::rename(&tmp_snap, &snap_dir) {
                if old_snap.exists() {
                    let _ = fs::rename(&old_snap, &snap_dir);
                }
                return Err(format!("failed to install snapshot: {e}"));
            }
            if old_snap.exists() {
                storage::make_writable_and_remove_all(&old_snap);
            }

            Ok(JsonValue::object([
                ("snapshot_dir", JsonValue::from(snap_dir.to_string_lossy().as_ref())),
                ("fingerprint", JsonValue::from(fp)),
                ("total_ms", JsonValue::from(t0.elapsed().as_millis() as u64)),
            ]))
        })();

        if res.is_err() {
            storage::make_writable_and_remove_all(&tmp_snap);
            wipe_ephemeral_overlays(&self.cfg);
        }

        {
            let mut mgr = self.ssh_vm.lock().unwrap();
            mgr.paused_for_snapshot = false;
            self.ssh_cv.notify_all();
        }
        res
    }

    fn status_json(&self) -> JsonValue {
        let uptime_sec = self.started_at.elapsed().as_secs();
        let fp = self.cfg.snapshot_fingerprint();
        match self.cfg.mode {
            Mode::ExternalBuilder => {
                let mut ext = self.ext.lock().unwrap();
                ext.reap_dead_slots();
                let snap_dir = &self.cfg.external_builder.snapshot_dir;
                let snap_meta = external_builder::read_snapshot_meta(snap_dir);
                let snap_valid = snap_meta
                    .as_ref()
                    .map(|m| m.fingerprint == fp)
                    .unwrap_or(false);

                let active_jobs: Vec<JsonValue> = ext
                    .active
                    .iter()
                    .map(|(id, s)| {
                        JsonValue::object([
                            ("job_id", JsonValue::from(id.as_str())),
                            ("pid", JsonValue::from(s.pid)),
                            ("started_epoch", JsonValue::from(s.started_epoch)),
                        ])
                    })
                    .collect();

                let recent_builds: Vec<JsonValue> = ext
                    .recent
                    .iter()
                    .map(|r| {
                        JsonValue::object([
                            ("job_id", JsonValue::from(r.job_id.as_str())),
                            ("finished_epoch", JsonValue::from(r.finished_epoch)),
                            ("rc", JsonValue::from(r.rc)),
                            ("restore_ms", JsonValue::from(r.restore_ms)),
                            ("total_ms", JsonValue::from(r.total_ms)),
                            ("mode", JsonValue::from(r.mode.as_str())),
                            ("panicked", JsonValue::from(r.panicked)),
                            ("put_bytes", JsonValue::from(r.put_bytes)),
                            ("image_miss_bytes", JsonValue::from(r.image_miss_bytes)),
                            ("boot_retries", JsonValue::from(r.boot_retries)),
                        ])
                    })
                    .collect();

                let prov = self.prov.lock().unwrap().clone();
                let eff_uuid = self.cfg.effective_root_uuid().ok();
                JsonValue::object([
                    ("mode", JsonValue::from("external-builder")),
                    ("backend", JsonValue::from(self.cfg.backend.as_str())),
                    ("daemon_running", JsonValue::from(true)),
                    ("uptime_sec", JsonValue::from(uptime_sec)),
                    ("provisioning_phase", JsonValue::from(prov.phase.as_str())),
                    ("provisioning_detail", JsonValue::from(prov.detail.as_str())),
                    (
                        "provisioning_error",
                        JsonValue::from(prov.error.as_deref()),
                    ),
                    ("provisioning_ready", JsonValue::from(prov.ready)),
                    ("root_uuid", JsonValue::from(eff_uuid.as_deref())),
                    ("active_builds", JsonValue::from(ext.active.len())),
                    ("max_concurrent_vms", JsonValue::from(ext.max_slots)),
                    ("active_jobs", JsonValue::Array(active_jobs)),
                    ("snapshot_dir", JsonValue::from(snap_dir.to_string_lossy().as_ref())),
                    ("snapshot_present", JsonValue::from(snap_meta.is_some())),
                    ("snapshot_fresh", JsonValue::from(snap_valid)),
                    (
                        "snapshot_created_epoch",
                        JsonValue::from(snap_meta.as_ref().map(|m| m.created_epoch)),
                    ),
                    (
                        "snapshot_prewarm",
                        external_builder::prewarm_status_json(snap_meta.as_ref()),
                    ),
                    ("recent_builds", JsonValue::Array(recent_builds)),
                ])
            }
            Mode::SshNg => {
                let prov = self.prov.lock().unwrap().clone();
                let eff_uuid = self.cfg.effective_root_uuid().ok();
                let mut mgr = self.ssh_vm.lock().unwrap();
                let vm_pid = mgr.vm.as_mut().and_then(|v| {
                    if v.is_alive() {
                        Some(v.pid())
                    } else {
                        None
                    }
                });
                let idle_rem = if mgr.state == VmState::Running && mgr.active_conns == 0 {
                    mgr.idle_deadline
                        .map(|d| d.saturating_duration_since(Instant::now()).as_secs())
                } else {
                    None
                };
                JsonValue::object([
                    ("mode", JsonValue::from("ssh-ng")),
                    ("backend", JsonValue::from(self.cfg.backend.as_str())),
                    ("lifecycle", JsonValue::from(self.cfg.lifecycle.mode.as_str())),
                    ("daemon_running", JsonValue::from(true)),
                    ("uptime_sec", JsonValue::from(uptime_sec)),
                    ("provisioning_phase", JsonValue::from(prov.phase.as_str())),
                    ("provisioning_detail", JsonValue::from(prov.detail.as_str())),
                    (
                        "provisioning_error",
                        JsonValue::from(prov.error.as_deref()),
                    ),
                    ("provisioning_ready", JsonValue::from(prov.ready)),
                    ("root_uuid", JsonValue::from(eff_uuid.as_deref())),
                    ("state", JsonValue::from(mgr.state.as_str())),
                    ("vm_pid", JsonValue::from(vm_pid)),
                    ("active_connections", JsonValue::from(mgr.active_conns)),
                    ("idle_timeout_sec", JsonValue::from(self.cfg.lifecycle.idle_timeout_sec)),
                    ("idle_remaining_sec", JsonValue::from(idle_rem)),
                    ("warm_snapshot_ready", JsonValue::from(self.ssh_snapshot_ready())),
                    ("last_wake_ms", JsonValue::from(mgr.last_wake_ms)),
                    (
                        "last_wake_source",
                        JsonValue::from(mgr.last_wake_source.as_deref()),
                    ),
                    ("ssh_host_alias", JsonValue::from(self.cfg.ssh.host_alias.as_str())),
                ])
            }
        }
    }
}

fn wipe_ephemeral_overlays(cfg: &Config) {
    for name in ["disk-overlay.raw", "disk-overlay.qcow2"] {
        let p = cfg.state_dir.join(name);
        if p.exists() && fs::remove_file(&p).is_ok() {
            eprintln!("orchard(daemon): removed ephemeral overlay {}", p.display());
        }
    }
}

fn probe_ssh_banner(addr: &str) -> bool {
    let Ok(sock_addr) = addr.parse::<SocketAddr>() else {
        return false;
    };
    let Ok(mut s) = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(1)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
    let mut buf = [0u8; 32];
    match s.read(&mut buf) {
        Ok(n) if n >= 4 => &buf[..4] == b"SSH-",
        _ => false,
    }
}

fn sync_guest_clock(cfg: &Config, port: u16) {
    let key = cfg.effective_ssh_key();
    if !key.is_file() {
        return;
    }
    // Format UTC timestamp for macOS BSD `date -u mmddHHMMyyyy.SS`
    let ts = format_bsd_utc_date(now_epoch());
    let mut cmd = Command::new(&cfg.tools.ssh);
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=3",
        "-i",
    ])
    .arg(&key)
    .args([
        "-p",
        &port.to_string(),
        &format!("{}@127.0.0.1", cfg.ssh.user),
        &format!("date -u {ts} >/dev/null 2>&1 || sudo -n date -u {ts} >/dev/null 2>&1 || true"),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    sys::configure_child_isolation(&mut cmd, false);
    if let Ok(mut child) = cmd.spawn() {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn run_ssh_sync(cfg: &Config, key: &PathBuf, port: u16) -> bool {
    let mut cmd = Command::new(&cfg.tools.ssh);
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=2",
        "-i",
    ])
    .arg(key)
    .args([
        "-p",
        &port.to_string(),
        &format!("{}@127.0.0.1", cfg.ssh.user),
        "sync && sync",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    sys::configure_child_isolation(&mut cmd, false);
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

/// Pure-Rust civil date calculation (Howard Hinnant's algorithm) for `date -u mmddHHMMyyyy.SS`.
pub fn format_bsd_utc_date(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86400) as i64;
    let rem = epoch_secs % 86400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{m:02}{d:02}{hour:02}{minute:02}{year:04}.{second:02}")
}

fn handle_rpc_client(state: Arc<DaemonState>, mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let req = match rpc::read_rpc_request(&stream) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(e) => {
            let _ = rpc::write_rpc_err(&mut stream, &format!("malformed request: {e}"));
            return;
        }
    };

    let op = req.get_str("op").unwrap_or("");
    match op {
        "status" => {
            let data = state.status_json();
            let _ = rpc::write_rpc_ok(&mut stream, data);
        }
        "sleep" => {
            let force = req.get_bool("force").unwrap_or(false);
            if state.cfg.mode != Mode::SshNg || state.cfg.lifecycle.mode != LifecycleMode::Ephemeral
            {
                let _ = rpc::write_rpc_err(
                    &mut stream,
                    "sleep is only supported in ssh-ng ephemeral mode",
                );
                return;
            }
            let reason = if force {
                "manual sleep (forced)"
            } else {
                "manual sleep"
            };
            match state.send_ssh_teardown(reason, force, true) {
                Ok(()) => {
                    let _ = rpc::write_rpc_ok(
                        &mut stream,
                        JsonValue::object([("state", JsonValue::from("stopped"))]),
                    );
                }
                Err(e) => {
                    let _ = rpc::write_rpc_err(&mut stream, &e);
                }
            }
        }
        "snapshot" => {
            if let Err(e) = state.wait_until_artifacts_ready() {
                let _ = rpc::write_rpc_err(&mut stream, &e);
                return;
            }
            let Some(_snap_busy) = SnapshotBusyGuard::try_acquire(&state.snapshot_in_progress) else {
                let _ = rpc::write_rpc_err(&mut stream, "snapshot capture already in progress");
                return;
            };
            let debug = req.get_bool("debug").unwrap_or(false);
            let res = match state.cfg.mode {
                Mode::ExternalBuilder => capture_external(&state, debug),
                Mode::SshNg => state.send_ssh_capture_snapshot(),
            };
            match res {
                Ok(data) => {
                    let _ = rpc::write_rpc_ok(&mut stream, data);
                }
                Err(e) => {
                    let _ = rpc::write_rpc_err(&mut stream, &e);
                }
            }
        }
        "acquire_slot" => {
            let job_id = req
                .get_str("job_id")
                .unwrap_or("unknown")
                .to_string();
            let pid = req.get_i64("pid").unwrap_or(0) as i32;
            if let Err(e) = state.wait_until_ready() {
                let _ = rpc::write_rpc_err(&mut stream, &e);
                return;
            }
            if let Some(names) = req.get_array("input_names") {
                state.record_build_inputs(names);
            }
            let mut ext = state.ext.lock().unwrap();
            loop {
                ext.reap_dead_slots();
                if sys::shutdown_requested() {
                    let _ = rpc::write_rpc_err(&mut stream, "daemon shutting down");
                    return;
                }
                if !ext.snapshotting
                    && (ext.active.len() < ext.max_slots || ext.active.contains_key(&job_id))
                {
                    ext.active.insert(
                        job_id.clone(),
                        ActiveSlot {
                            pid,
                            started_epoch: now_epoch(),
                        },
                    );
                    ext.last_activity = now_epoch();
                    let data = JsonValue::object([
                        ("job_id", JsonValue::from(job_id.as_str())),
                        ("active", JsonValue::from(ext.active.len())),
                        ("max", JsonValue::from(ext.max_slots)),
                    ]);
                    drop(ext);
                    if rpc::write_rpc_ok(&mut stream, data).is_err() {
                        let mut ext2 = state.ext.lock().unwrap();
                        ext2.active.remove(&job_id);
                        state.ext_cv.notify_all();
                    }
                    return;
                }
                let (guard, _) = state
                    .ext_cv
                    .wait_timeout(ext, Duration::from_secs(2))
                    .unwrap();
                ext = guard;
            }
        }
        "release_slot" => {
            let job_id = req.get_str("job_id").unwrap_or("unknown").to_string();
            let rc = req.get_i64("rc").unwrap_or(-1) as i32;
            let restore_ms = req.get_u64("restore_ms").unwrap_or(0);
            let total_ms = req.get_u64("total_ms").unwrap_or(0);
            let mode = req.get_str("mode").unwrap_or("unknown").to_string();
            let panicked = req.get_bool("panicked").unwrap_or(false);
            let put_bytes = req.get_u64("put_bytes").unwrap_or(0);
            let image_miss_bytes = req.get_u64("image_miss_bytes").unwrap_or(0);
            let snapshot_epoch = req.get_u64("snapshot_epoch").unwrap_or(0);
            let boot_retries = req.get_u64("boot_retries").unwrap_or(0);

            let mut ext = state.ext.lock().unwrap();
            ext.active.remove(&job_id);
            ext.last_activity = now_epoch();
            ext.released += 1;
            let seq = ext.released;
            if ext.recent.len() >= MAX_RECENT_BUILDS {
                ext.recent.pop_front();
            }
            ext.recent.push_back(BuildRecord {
                job_id,
                finished_epoch: now_epoch(),
                rc,
                restore_ms,
                total_ms,
                mode,
                panicked,
                put_bytes,
                image_miss_bytes,
                snapshot_epoch,
                boot_retries,
                seq,
            });
            let active_now = ext.active.len();
            state.ext_cv.notify_all();
            drop(ext);

            let _ = rpc::write_rpc_ok(
                &mut stream,
                JsonValue::object([("active", JsonValue::from(active_now))]),
            );
        }
        other => {
            let _ = rpc::write_rpc_err(&mut stream, &format!("unknown RPC op '{other}'"));
        }
    }
}

fn spawn_watchdog_thread() {
    let Ok(usec_str) = std::env::var("WATCHDOG_USEC") else {
        return;
    };
    let Ok(usec) = usec_str.parse::<u64>() else {
        return;
    };
    if usec == 0 {
        return;
    }
    let interval = Duration::from_micros((usec / 2).max(1_000_000));
    thread::spawn(move || {
        while !sys::shutdown_requested() {
            let _ = sys::sd_notify("WATCHDOG=1");
            let mut slept = Duration::ZERO;
            while slept < interval && !sys::shutdown_requested() {
                let step = Duration::from_millis(250).min(interval - slept);
                thread::sleep(step);
                slept += step;
            }
        }
    });
}

fn handle_ephemeral_ssh_client(state: Arc<DaemonState>, client: TcpStream) {
    {
        let mut mgr = state.ssh_vm.lock().unwrap();
        while mgr.paused_for_snapshot && !sys::shutdown_requested() {
            let (guard, _) = state
                .ssh_cv
                .wait_timeout(mgr, Duration::from_millis(200))
                .unwrap();
            mgr = guard;
        }
        if sys::shutdown_requested() {
            return;
        }
        mgr.active_conns += 1;
        mgr.idle_deadline = None;
    }
    state.write_proxy_state_file();

    let res = (|| -> Result<(), String> {
        state.wait_until_ready()?;
        state.send_ssh_wake()?;
        let target = format!("127.0.0.1:{}", state.cfg.lifecycle.internal_ssh_port);
        let upstream = TcpStream::connect(&target)
            .map_err(|e| format!("failed to connect to internal sshd {target}: {e}"))?;
        let _ = client.set_nodelay(true);
        let _ = upstream.set_nodelay(true);

        let mut c_read = client.try_clone().map_err(|e| e.to_string())?;
        let mut c_write = client;
        let mut u_read = upstream.try_clone().map_err(|e| e.to_string())?;
        let mut u_write = upstream;

        let t1 = thread::spawn(move || {
            let mut buf = [0u8; 64 * 1024];
            loop {
                match c_read.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if u_write.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = u_write.shutdown(Shutdown::Write);
        });

        let mut buf = [0u8; 64 * 1024];
        loop {
            match u_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if c_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        // Shutdown both directions so a half-open client cannot pin t1.join() / active_conns
        let _ = c_write.shutdown(Shutdown::Both);
        let _ = t1.join();
        Ok(())
    })();

    if let Err(e) = res {
        eprintln!("orchard(proxy): connection error: {e}");
    }

    {
        let mut mgr = state.ssh_vm.lock().unwrap();
        mgr.active_conns = mgr.active_conns.saturating_sub(1);
        if mgr.active_conns == 0 && mgr.state == VmState::Running && !sys::shutdown_requested() {
            mgr.idle_deadline =
                Some(Instant::now() + Duration::from_secs(state.cfg.lifecycle.idle_timeout_sec));
        }
        state.ssh_cv.notify_all();
    }
    state.write_proxy_state_file();
}

/// Dedicated long-lived SSH VM supervisor thread.
///
/// ALL `launch_ssh_vm_on_sup` / `teardown_ssh_vm_on_sup` / `capture_ssh_snapshot_on_sup`
/// calls execute exclusively on this single thread, which both:
/// 1. Keeps `PR_SET_PDEATHSIG(SIGKILL)` bound to a thread that lives for the full
///    lifetime of `orchard daemon` (never killed when an SSH client disconnects), and
/// 2. Serializes all VM lifecycle mutations without races.
fn spawn_ssh_vm_supervisor(state: Arc<DaemonState>) {
    thread::spawn(move || {
        let mut persistent_retry_after: Option<Instant> = None;

        loop {
            if let Some(cmd) = state.ssh_cmds.pop_wait(Duration::from_millis(200)) {
                match cmd {
                    SshSupCmd::Wake { reply } => {
                        let res = state.ensure_ephemeral_vm_running_on_sup();
                        reply.send(res);
                    }
                    SshSupCmd::Teardown {
                        reason,
                        force,
                        wipe_overlays,
                        reply,
                    } => {
                        let res = state.teardown_ssh_vm_on_sup(&reason, force, wipe_overlays);
                        reply.send(res);
                    }
                    SshSupCmd::CaptureSnapshot { reply } => {
                        let res = state.capture_ssh_snapshot_on_sup();
                        reply.send(res);
                    }
                    SshSupCmd::Shutdown { reply } => {
                        let _ = state.teardown_ssh_vm_on_sup(
                            "daemon shutdown",
                            true,
                            state.cfg.lifecycle.mode == LifecycleMode::Ephemeral,
                        );
                        reply.send(());
                        break;
                    }
                }
                continue;
            }

            if sys::shutdown_requested() {
                continue;
            }

            match state.cfg.lifecycle.mode {
                LifecycleMode::Ephemeral => {
                    let action = {
                        let mut mgr = state.ssh_vm.lock().unwrap();
                        if let Some(vm) = mgr.vm.as_mut() {
                            if !vm.is_alive() {
                                let _ = mgr.vm.take();
                                mgr.state = VmState::Stopped;
                                mgr.idle_deadline = None;
                                Some(None)
                            } else if mgr.active_conns == 0
                                && mgr.state == VmState::Running
                                && !mgr.paused_for_snapshot
                            {
                                if sys::take_sleep_requested() {
                                    Some(Some("manual sleep (SIGUSR1)".to_string()))
                                } else if mgr
                                    .idle_deadline
                                    .map(|d| Instant::now() >= d)
                                    .unwrap_or(false)
                                {
                                    Some(Some(format!(
                                        "idle for {}s",
                                        state.cfg.lifecycle.idle_timeout_sec
                                    )))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    match action {
                        Some(Some(reason)) => {
                            let _ = state.teardown_ssh_vm_on_sup(&reason, false, true);
                        }
                        Some(None) => {
                            state.write_proxy_state_file();
                        }
                        None => {}
                    }
                }
                LifecycleMode::Persistent => {
                    if !state.is_ready() {
                        continue;
                    }
                    let should_launch = {
                        let mut mgr = state.ssh_vm.lock().unwrap();
                        if mgr.paused_for_snapshot {
                            false
                        } else {
                            let alive = mgr.vm.as_mut().map(|v| v.is_alive()).unwrap_or(false);
                            if !alive {
                                mgr.vm = None;
                                persistent_retry_after
                                    .map(|t| Instant::now() >= t)
                                    .unwrap_or(true)
                            } else {
                                false
                            }
                        }
                    };
                    if should_launch {
                        {
                            let mut mgr = state.ssh_vm.lock().unwrap();
                            mgr.state = VmState::Starting;
                        }
                        let port = state.cfg.networking.ssh_port;
                        let bind = state.cfg.networking.ssh_bind.clone();
                        match state.launch_ssh_vm_on_sup(&bind, port, false) {
                            Ok((vm, source)) => {
                                eprintln!(
                                    "orchard(daemon): started persistent macOS VM (pid={}, {source})",
                                    vm.pid()
                                );
                                let mut mgr = state.ssh_vm.lock().unwrap();
                                mgr.vm = Some(vm);
                                mgr.state = VmState::Running;
                                mgr.last_wake_source = Some(source.to_string());
                                persistent_retry_after = None;
                            }
                            Err(e) => {
                                eprintln!(
                                    "orchard(daemon): failed to start persistent VM: {e}; retrying in 3s"
                                );
                                let mut mgr = state.ssh_vm.lock().unwrap();
                                mgr.state = VmState::Failed;
                                persistent_retry_after =
                                    Some(Instant::now() + Duration::from_secs(3));
                            }
                        }
                    }
                }
            }
        }
    });
}

fn spawn_ssh_ephemeral_proxy(state: Arc<DaemonState>) -> Result<(), String> {
    let bind_addr = format!(
        "{}:{}",
        state.cfg.networking.ssh_bind, state.cfg.networking.ssh_port
    );
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("failed to bind ephemeral SSH proxy on {bind_addr}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;
    state.write_proxy_state_file();
    eprintln!(
        "orchard(daemon): ephemeral SSH proxy listening on {bind_addr} (idle_timeout={}s, warm_snapshot={})",
        state.cfg.lifecycle.idle_timeout_sec,
        if state.ssh_snapshot_ready() { "yes" } else { "no" }
    );

    // Accept loop thread
    let accept_state = Arc::clone(&state);
    thread::spawn(move || {
        while !sys::shutdown_requested() {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let st = Arc::clone(&accept_state);
                    thread::spawn(move || handle_ephemeral_ssh_client(st, stream));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    if !sys::shutdown_requested() {
                        eprintln!("orchard(proxy): accept error: {e}");
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }
    });

    Ok(())
}

/// Capture the external-builder snapshot; the caller holds `SnapshotBusyGuard`.
/// New build slots wait while the snapshot is swapped into place.
fn capture_external(state: &Arc<DaemonState>, debug: bool) -> Result<JsonValue, String> {
    let st = Arc::clone(state);
    capture::capture_external_snapshot_with_swap_hook(&state.cfg, debug, move || {
        st.ext.lock().unwrap().snapshotting = true;
        ExtSwapGuard { state: st }
    })
}

/// Re-capture the warm snapshot once its store image is stale and the daemon
/// is idle (`auto_refresh::should_refresh`). A failed capture still restarts
/// the minimum interval, so it is not retried at once.
fn spawn_auto_refresh_thread(state: Arc<DaemonState>) {
    thread::spawn(move || {
        let cfg = &state.cfg;
        let policy = Policy::from_config(&cfg.external_builder);
        let snap_dir = &cfg.external_builder.snapshot_dir;
        let mut last_attempt = 0;
        // Misses the planner found nothing to add for are spent: they must not
        // later combine with an unrelated new hot root.
        let mut spent_seq = 0;
        while !sys::shutdown_requested() {
            thread::sleep(AUTO_REFRESH_TICK);
            let Some(meta) =
                external_builder::snapshot_is_valid(snap_dir, &cfg.snapshot_fingerprint())
            else {
                continue;
            };
            let (facts, released) = {
                let mut ext = state.ext.lock().unwrap();
                ext.reap_dead_slots();
                let misses = ext
                    .recent
                    .iter()
                    .filter(|r| {
                        r.mode == "warm-snapshot"
                            && r.snapshot_epoch == meta.created_epoch
                            && r.seq > spent_seq
                    })
                    .map(|r| r.image_miss_bytes)
                    .collect();
                let facts = Facts {
                    now: now_epoch(),
                    provisioning_ready: state.is_ready(),
                    capture_running: state.snapshot_in_progress.load(Ordering::SeqCst),
                    active_builds: ext.active.len(),
                    last_activity: ext.last_activity,
                    last_capture: meta.created_epoch.max(last_attempt),
                    misses,
                };
                (facts, ext.released)
            };
            let reason = auto_refresh::should_refresh(&facts, &policy, || {
                let roots: Vec<String> = match store_image::plan_for_capture(cfg) {
                    Ok(plan) => plan
                        .roots
                        .into_iter()
                        .filter(|r| !meta.store_image.contains(r))
                        .collect(),
                    Err(e) => {
                        eprintln!("orchard(daemon): WARN: auto-refresh: planning the store image failed: {e}");
                        Vec::new()
                    }
                };
                if roots.is_empty() {
                    eprintln!(
                        "orchard(daemon): auto-refresh: recent builds missed the store image, \
                         but no trusted hot root that fits it is missing; not refreshing"
                    );
                    spent_seq = released;
                }
                roots
            });
            let Some(reason) = reason else {
                continue;
            };
            let Some(_snap_busy) = SnapshotBusyGuard::try_acquire(&state.snapshot_in_progress)
            else {
                continue;
            };
            eprintln!("orchard(daemon): auto-refresh: re-capturing the warm snapshot: {reason}");
            last_attempt = now_epoch();
            match capture_external(&state, false) {
                Ok(info) => eprintln!(
                    "orchard(daemon): auto-refresh: snapshot replaced in {}ms",
                    info.get_u64("total_ms").unwrap_or(0)
                ),
                Err(e) => eprintln!(
                    "orchard(daemon): WARN: auto-refresh: capture failed ({e}); \
                     next attempt after {}s at the earliest",
                    policy.min_interval_sec
                ),
            }
        }
    });
}

/// Background bootstrap thread: fetches/provisions artifacts asynchronously
/// after `READY=1` (so `nixos-rebuild switch` returns immediately) and captures
/// an initial warm snapshot when `lifecycle.snapshot.autoWarm` is enabled.
fn spawn_bootstrap_thread(state: Arc<DaemonState>) {
    thread::spawn(move || {
        let res = provision::provision_all(&state.cfg, false, |phase, detail| {
            state.set_provision(phase, detail);
        });
        if let Err(e) = res {
            state.mark_provision_failed(e);
            return;
        }
        state.mark_artifacts_ready();

        if sys::shutdown_requested() {
            return;
        }

        if state.cfg.backend == Backend::CloudHypervisor
            && state.cfg.lifecycle.snapshot_enable
            && state.cfg.lifecycle.snapshot_auto_warm
        {
            match state.cfg.mode {
                Mode::ExternalBuilder => {
                    let fp = state.cfg.snapshot_fingerprint();
                    let snap_dir = &state.cfg.external_builder.snapshot_dir;
                    // Repair snapshots captured before files were published group-readable
                    if snap_dir.join("vm").is_dir() {
                        if let Err(e) = external_builder::make_snapshot_group_readable(snap_dir) {
                            eprintln!("orchard(daemon): warning: cannot make snapshot group-readable: {e}");
                        }
                    }
                    if external_builder::snapshot_is_valid(snap_dir, &fp).is_none() {
                        if let Some(_snap_busy) =
                            SnapshotBusyGuard::try_acquire(&state.snapshot_in_progress)
                        {
                            state.set_provision(
                                "warming_snapshot",
                                "capturing initial Cloud Hypervisor warm snapshot",
                            );
                            match capture_external(&state, false) {
                                Ok(info) => {
                                    eprintln!(
                                        "orchard(daemon): auto-warmed snapshot in {}ms",
                                        info.get_u64("capture_ms").unwrap_or(0)
                                    );
                                }
                                Err(e) => {
                                    eprintln!(
                                        "orchard(daemon): warning: initial warm snapshot capture failed ({e}); builds will use cold boot"
                                    );
                                }
                            }
                        }
                    }
                }
                Mode::SshNg
                    if state.cfg.lifecycle.mode == LifecycleMode::Ephemeral
                        && !state.ssh_snapshot_ready() =>
                {
                    if let Some(_snap_busy) =
                        SnapshotBusyGuard::try_acquire(&state.snapshot_in_progress)
                    {
                        state.set_provision(
                            "warming_snapshot",
                            "capturing initial Cloud Hypervisor warm snapshot",
                        );
                        match state.send_ssh_capture_snapshot() {
                            Ok(_) => {
                                eprintln!("orchard(daemon): auto-warmed ssh-ng snapshot");
                            }
                            Err(e) => {
                                eprintln!(
                                    "orchard(daemon): warning: initial warm snapshot capture failed ({e}); wakes will use cold boot"
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        state.mark_provision_ready();
        eprintln!(
            "orchard(daemon): initialization complete ({})",
            state.cfg.mode.as_str()
        );
    });
}

pub fn run_daemon(cfg: Config) -> i32 {
    sys::install_signal_handlers();

    if let Err(e) = fs::create_dir_all(&cfg.state_dir) {
        eprintln!(
            "orchard(daemon): failed to create state_dir {}: {e}",
            cfg.state_dir.display()
        );
        return 1;
    }
    if let Err(e) = fs::create_dir_all(&cfg.runtime_dir) {
        eprintln!(
            "orchard(daemon): failed to create runtime_dir {}: {e}",
            cfg.runtime_dir.display()
        );
        return 1;
    }
    if let Err(e) = fetch::ensure_ssh_keypair(&cfg) {
        eprintln!("orchard(daemon): warning: {e}");
    }

    let listener = match rpc::bind_control_socket(&cfg.control_socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "orchard(daemon): failed to bind control socket {}: {e}",
                cfg.control_socket.display()
            );
            return 1;
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("orchard(daemon): failed to set control socket nonblocking: {e}");
        return 1;
    }

    let mode_str = cfg.mode.as_str();
    let control_sock_path = cfg.control_socket.clone();
    let state = Arc::new(DaemonState::new(cfg));

    if state.cfg.mode == Mode::SshNg {
        spawn_ssh_vm_supervisor(Arc::clone(&state));
        if state.cfg.lifecycle.mode == LifecycleMode::Ephemeral {
            if let Err(e) = spawn_ssh_ephemeral_proxy(Arc::clone(&state)) {
                eprintln!("orchard(daemon): {e}");
                state.send_ssh_shutdown();
                let _ = fs::remove_file(&control_sock_path);
                return 1;
            }
        }
    } else {
        eprintln!(
            "orchard(daemon): external-builder coordinator listening (max_concurrent_vms={}, control={})",
            state.cfg.external_builder.max_concurrent_vms,
            control_sock_path.display()
        );
    }

    spawn_bootstrap_thread(Arc::clone(&state));
    if state.cfg.mode == Mode::ExternalBuilder
        && state.cfg.backend == Backend::CloudHypervisor
        && state.cfg.lifecycle.snapshot_enable
        && state.cfg.external_builder.auto_refresh
    {
        spawn_auto_refresh_thread(Arc::clone(&state));
    }
    spawn_watchdog_thread();
    let _ = sys::sd_notify(&format!("READY=1\nSTATUS=nix-orchard daemon ready ({mode_str})"));

    while !sys::shutdown_requested() {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let st = Arc::clone(&state);
                thread::spawn(move || handle_rpc_client(st, stream));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                if !sys::shutdown_requested() {
                    eprintln!("orchard(daemon): control accept error: {e}");
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    let _ = sys::sd_notify("STOPPING=1\nSTATUS=shutting down nix-orchard daemon");
    state.prov_cv.notify_all();
    state.ext_cv.notify_all();
    state.ssh_cv.notify_all();
    if state.cfg.mode == Mode::SshNg {
        state.send_ssh_shutdown();
    }
    let _ = fs::remove_file(&control_sock_path);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bsd_utc_date_accurately() {
        // 2026-12-10 08:40:20 UTC = 1796892020
        assert_eq!(format_bsd_utc_date(0), "010100001970.00");
        assert_eq!(format_bsd_utc_date(1_700_000_000), "111422132023.20");
    }

    #[test]
    fn external_coordinator_reaps_dead_slots() {
        let mut coord = ExternalCoordinator::new(2);
        coord.active.insert(
            "dead-job".to_string(),
            ActiveSlot {
                pid: 999_999_999,
                started_epoch: 100,
            },
        );
        coord.active.insert(
            "live-job".to_string(),
            ActiveSlot {
                pid: sys::current_pid(),
                started_epoch: 101,
            },
        );
        coord.reap_dead_slots();
        assert!(!coord.active.contains_key("dead-job"));
        assert!(coord.active.contains_key("live-job"));
    }
}

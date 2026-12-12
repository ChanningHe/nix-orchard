//! Ergonomic CLI interface for `orchard`.

use crate::capture;
use crate::config::{Backend, Config, Mode};
use crate::daemon;
use crate::external_builder;
use crate::fetch;
use crate::json::JsonValue;
use crate::rpc;
use crate::stream;
use crate::sys;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    eprintln!(
        "orchard {VERSION} — nix-orchard unified daemon, external-builder & CLI

USAGE:
  orchard [--config <path>] [--json] <command> [args...]

COMMANDS:
  daemon                                      Run unified nix-orchard daemon
  external-build <build.json> [--timing-file <path>] [--debug]
                                              Execute a Nix 2.32+ external-builder request
  stream-put <build.json> <stream-file> <nonce-hex>
                                              Write a build's PUT stream disk (the build path's
                                              step, for a cold boot: every input)
  stream-get <build.json> <stream-file> <nonce-hex>
                                              Verify an OUT stream disk and install the outputs
  status [--json]                             Show mode-aware service, VM & snapshot status
  doctor [--json]                             Run host KVM, reflink, snapshot & Nix diagnostics
  snapshot [--debug] [--force-standalone]
                                              Capture/refresh Cloud Hypervisor warm snapshot;
                                              external-builder: pre-warms dyld closures for
                                              the trusted paths recent builds used
  sleep [--force]                             Tear down idle ephemeral VM (ssh-ng mode)
  test [attr]                                 Run aarch64-darwin build test (mode-aware)
  ssh [args...]                               Open SSH session to hosted macOS (ssh-ng mode)
  ping                                        Check SSH & nix-daemon connectivity (ssh-ng mode)
  console                                     Tail live XNU / macOS console log
  fetch [--force] [--force-standalone]        Fetch & verify disk image and kernel collection
  reset-overlay                               Remove CoW disk overlays for a clean boot
  pubkey                                      Print SSH public key for macOS authorization

GLOBAL OPTIONS:
  --config <path>   Path to config.json (default: $ORCHARD_CONFIG or /etc/nix-orchard/config.json)
  --json            Emit machine-readable JSON output where supported
  -h, --help        Show this help
  -V, --version     Show version"
    );
}

pub fn run(args: Vec<String>) -> i32 {
    let mut config_override: Option<PathBuf> = None;
    let mut json_output = false;
    let mut cmd_name: Option<String> = None;
    let mut cmd_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        if cmd_name.is_none() {
            match a.as_str() {
                "-h" | "--help" | "help" => {
                    print_usage();
                    return 0;
                }
                "-V" | "--version" => {
                    println!("orchard {VERSION}");
                    return 0;
                }
                "--config" => {
                    if i + 1 >= args.len() {
                        eprintln!("orchard: --config requires a path");
                        return 2;
                    }
                    config_override = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                    continue;
                }
                "--json" => {
                    json_output = true;
                    i += 1;
                    continue;
                }
                _ if a.starts_with('-') => {
                    eprintln!("orchard: unknown global flag '{a}'");
                    print_usage();
                    return 2;
                }
                _ => {
                    cmd_name = Some(a.clone());
                    i += 1;
                    continue;
                }
            }
        } else {
            // For `ssh`, forward all remaining arguments untouched to OpenSSH
            if cmd_name.as_deref() == Some("ssh") {
                cmd_args.push(a.clone());
                i += 1;
                continue;
            }
            if a == "--config" {
                if i + 1 >= args.len() {
                    eprintln!("orchard: --config requires a path");
                    return 2;
                }
                config_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
                continue;
            }
            if a == "--json" {
                json_output = true;
                i += 1;
                continue;
            }
            cmd_args.push(a.clone());
            i += 1;
        }
    }

    let Some(cmd) = cmd_name else {
        print_usage();
        return 0;
    };

    if cmd_args.iter().any(|a| a == "-h" || a == "--help") && cmd != "ssh" {
        print_usage();
        return 0;
    }

    let cfg_path = Config::resolve_path(config_override.as_deref());
    let cfg = match Config::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("orchard: {e}");
            return 1;
        }
    };

    match cmd.as_str() {
        "daemon" => daemon::run_daemon(cfg),
        "external-build" => cmd_external_build(&cfg, &cmd_args),
        "stream-put" | "stream-get" => cmd_stream(&cfg, &cmd, &cmd_args),
        capture::CHILD_COMMAND => capture::run_capture_child(&cfg, &cmd_args),
        "status" => cmd_status(&cfg, json_output),
        "doctor" => cmd_doctor(&cfg, json_output),
        "snapshot" | "warm-snapshot" => cmd_snapshot(&cfg, &cmd_args, json_output),
        "sleep" => cmd_sleep(&cfg, &cmd_args, json_output),
        "test" => cmd_test(&cfg, &cmd_args),
        "ssh" => cmd_ssh(&cfg, &cmd_args),
        "ping" => cmd_ping(&cfg),
        "console" => cmd_console(&cfg),
        "fetch" | "fetch-images" => cmd_fetch(&cfg, &cmd_args),
        "reset-overlay" => cmd_reset_overlay(&cfg),
        "pubkey" => cmd_pubkey(&cfg),
        other => {
            eprintln!("orchard: unknown command '{other}'");
            print_usage();
            2
        }
    }
}

/// `stream-put` and `stream-get`: the build path's two stream steps on their own.
fn cmd_stream(cfg: &Config, cmd: &str, args: &[String]) -> i32 {
    let [build_json, stream_file, nonce] = args else {
        eprintln!("usage: orchard {cmd} <build.json> <stream-file> <nonce-hex>");
        return 2;
    };
    let res = stream::parse_nonce(nonce).and_then(|nonce| {
        let raw = fs::read_to_string(build_json)
            .map_err(|e| format!("failed to read {build_json}: {e}"))?;
        let req = external_builder::BuildRequest::from_json_str(&raw)?;
        let stream_file = Path::new(stream_file);
        if cmd == "stream-put" {
            external_builder::put_build(cfg, &req, stream_file, &nonce, &Default::default())
                .map(drop)
        } else {
            external_builder::get_build(cfg, &req, stream_file, &nonce).map(drop)
        }
    });
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("orchard {cmd}: {e}");
            1
        }
    }
}

fn cmd_external_build(cfg: &Config, args: &[String]) -> i32 {
    let mut build_json: Option<PathBuf> = None;
    let mut timing_file: Option<PathBuf> = None;
    let mut debug = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--timing-file" => {
                if i + 1 >= args.len() {
                    eprintln!("orchard external-build: --timing-file requires a path");
                    return 2;
                }
                timing_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--debug" => {
                debug = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                eprintln!("orchard external-build: unknown flag '{other}'");
                return 2;
            }
            path => {
                build_json = Some(PathBuf::from(path));
                i += 1;
            }
        }
    }

    let Some(req_path) = build_json else {
        eprintln!("orchard external-build: missing <build.json> argument");
        return 2;
    };

    external_builder::run_external_build(cfg, &req_path, timing_file.as_deref(), debug)
}

fn cmd_status(cfg: &Config, as_json: bool) -> i32 {
    let rpc_req = JsonValue::object([("op", JsonValue::from("status"))]);
    let mut permission_denied_msg: Option<String> = None;
    let status = match rpc::rpc_call(&cfg.control_socket, &rpc_req, Duration::from_secs(3)) {
        Ok(data) => data,
        Err(e) if e.is_permission_denied() => {
            let msg = format!(
                "permission denied on {} ({e}); add user to 'nix-orchard' group or run with sudo",
                cfg.control_socket.display()
            );
            permission_denied_msg = Some(msg.clone());
            let mut st = offline_status(cfg);
            if let Some(obj) = st.as_object_mut() {
                obj.insert("daemon_running".to_string(), JsonValue::Null);
                obj.insert(
                    "daemon_status".to_string(),
                    JsonValue::from("permission_denied"),
                );
                obj.insert("control_socket_error".to_string(), JsonValue::from(msg));
            }
            st
        }
        Err(_) => offline_status(cfg),
    };

    if as_json {
        println!("{}", status.to_string_pretty());
        return 0;
    }

    let daemon_running = status.get_bool("daemon_running").unwrap_or(false);
    println!(
        "nix-orchard ({}, backend={})",
        cfg.mode.as_str(),
        cfg.backend.as_str()
    );
    if let Some(msg) = permission_denied_msg {
        println!("  daemon       : unknown ({msg})");
    } else {
        println!(
            "  daemon       : {}",
            if daemon_running { "running" } else { "stopped" }
        );
    }
    if let Some(up) = status.get_u64("uptime_sec") {
        println!("  uptime       : {}s", up);
    }
    if let Some(phase) = status.get_str("provisioning_phase") {
        let detail = status.get_str("provisioning_detail").unwrap_or("");
        if phase == "ready" {
            println!("  provisioning : ready");
        } else if !detail.is_empty() && detail != phase {
            println!("  provisioning : {phase} ({detail})");
        } else {
            println!("  provisioning : {phase}");
        }
    }
    if let Some(uuid) = status.get_str("root_uuid") {
        println!("  root uuid    : {uuid}");
    }

    match cfg.mode {
        Mode::ExternalBuilder => {
            let active = status.get_usize("active_builds").unwrap_or(0);
            let max = status
                .get_usize("max_concurrent_vms")
                .unwrap_or(cfg.external_builder.max_concurrent_vms);
            let snap_present = status.get_bool("snapshot_present").unwrap_or(false);
            let snap_fresh = status.get_bool("snapshot_fresh").unwrap_or(false);
            println!("  build slots  : {active}/{max} active");
            println!(
                "  snapshot     : {} ({})",
                if snap_fresh {
                    "fresh"
                } else if snap_present {
                    "stale (run 'orchard snapshot')"
                } else {
                    "absent (cold boot; run 'orchard snapshot')"
                },
                cfg.external_builder.snapshot_dir.display()
            );
            if let Some(pw) = status
                .get("snapshot_prewarm")
                .filter(|v| v.as_object().is_some())
            {
                println!(
                    "  dyld prewarm : {} closures from {} paths in {}ms, self-check {}{}",
                    pw.get_u64("closures").unwrap_or(0),
                    pw.get_u64("roots").unwrap_or(0),
                    pw.get_u64("prewarm_ms").unwrap_or(0),
                    pw.get_str("selfcheck").unwrap_or("?"),
                    pw.get_str("error")
                        .map(|e| format!(" (WARN: {e})"))
                        .unwrap_or_default()
                );
            }
            if let Some(recent) = status.get_array("recent_builds") {
                if !recent.is_empty() {
                    println!("  recent builds: {} recorded", recent.len());
                    for b in recent.iter().rev().take(5) {
                        println!(
                            "    - {} rc={} mode={} restore={}ms total={}ms{}",
                            b.get_str("job_id").unwrap_or("?"),
                            b.get_i64("rc").unwrap_or(-1),
                            b.get_str("mode").unwrap_or("?"),
                            b.get_u64("restore_ms").unwrap_or(0),
                            b.get_u64("total_ms").unwrap_or(0),
                            if b.get_bool("panicked").unwrap_or(false) {
                                " [PANIC]"
                            } else {
                                ""
                            }
                        );
                    }
                }
            }
        }
        Mode::SshNg => {
            println!(
                "  lifecycle    : {}",
                status
                    .get_str("lifecycle")
                    .unwrap_or(cfg.lifecycle.mode.as_str())
            );
            println!(
                "  vm state     : {}",
                status.get_str("state").unwrap_or("unknown")
            );
            if let Some(pid) = status.get_u64("vm_pid") {
                println!("  vm pid       : {pid}");
            }
            if let Some(conns) = status.get_usize("active_connections") {
                println!("  ssh conns    : {conns}");
            }
            if let Some(rem) = status.get_u64("idle_remaining_sec") {
                println!("  idle sleep in: {rem}s");
            }
            println!(
                "  warm snapshot: {}",
                if status.get_bool("warm_snapshot_ready").unwrap_or(false) {
                    "ready"
                } else {
                    "absent/stale"
                }
            );
            println!("  ssh alias    : {}", cfg.ssh.host_alias);
        }
    }

    0
}

fn offline_status(cfg: &Config) -> JsonValue {
    let fp = cfg.snapshot_fingerprint();
    match cfg.mode {
        Mode::ExternalBuilder => {
            let snap_dir = &cfg.external_builder.snapshot_dir;
            let meta = external_builder::read_snapshot_meta(snap_dir);
            let fresh = meta.as_ref().map(|m| m.fingerprint == fp).unwrap_or(false);
            JsonValue::object([
                ("mode", JsonValue::from("external-builder")),
                ("backend", JsonValue::from(cfg.backend.as_str())),
                ("daemon_running", JsonValue::from(false)),
                ("active_builds", JsonValue::from(0)),
                (
                    "max_concurrent_vms",
                    JsonValue::from(cfg.external_builder.max_concurrent_vms),
                ),
                ("snapshot_dir", JsonValue::from(snap_dir.to_string_lossy().as_ref())),
                ("snapshot_present", JsonValue::from(meta.is_some())),
                ("snapshot_fresh", JsonValue::from(fresh)),
                (
                    "snapshot_prewarm",
                    external_builder::prewarm_status_json(meta.as_ref()),
                ),
                ("recent_builds", JsonValue::Array(Vec::new())),
            ])
        }
        Mode::SshNg => {
            let snap_dir = cfg.ssh_snapshot_dir();
            let ready = fs::read_to_string(snap_dir.join("meta"))
                .map(|s| s.trim() == fp)
                .unwrap_or(false)
                && snap_dir.join("vm/config.json").is_file();
            JsonValue::object([
                ("mode", JsonValue::from("ssh-ng")),
                ("backend", JsonValue::from(cfg.backend.as_str())),
                ("lifecycle", JsonValue::from(cfg.lifecycle.mode.as_str())),
                ("daemon_running", JsonValue::from(false)),
                ("state", JsonValue::from("stopped")),
                ("warm_snapshot_ready", JsonValue::from(ready)),
                ("ssh_host_alias", JsonValue::from(cfg.ssh.host_alias.as_str())),
            ])
        }
    }
}

struct CheckResult {
    name: &'static str,
    status: &'static str, // "ok" | "warn" | "fail"
    detail: String,
}

fn cmd_doctor(cfg: &Config, as_json: bool) -> i32 {
    let mut checks: Vec<CheckResult> = Vec::new();

    // 1. /dev/kvm read/write check
    let kvm_res = OpenOptions::new().read(true).write(true).open("/dev/kvm");
    checks.push(match kvm_res {
        Ok(_) => CheckResult {
            name: "kvm",
            status: "ok",
            detail: "/dev/kvm is readable and writable".into(),
        },
        Err(e) => CheckResult {
            name: "kvm",
            status: "fail",
            detail: format!("/dev/kvm not accessible: {e}"),
        },
    });

    // 2. Host CPU architecture & features
    let arch = std::env::consts::ARCH;
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let features = cpuinfo
        .lines()
        .find(|l| l.starts_with("Features"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    let has_paca = features.split_whitespace().any(|f| f == "paca");
    checks.push(CheckResult {
        name: "cpu",
        status: if arch == "aarch64" { "ok" } else { "fail" },
        detail: format!(
            "arch={arch}, paca={}",
            if has_paca { "yes" } else { "no (xnulinux-nopac compatible)" }
        ),
    });

    // 3. Reflink (ZFS/Btrfs/XFS FICLONE) test on state_dir
    let reflink_check = sys::probe_reflink(&cfg.state_dir);
    checks.push(match reflink_check {
        Ok(()) => CheckResult {
            name: "reflink",
            status: "ok",
            detail: format!("FICLONE CoW reflink works on {}", cfg.state_dir.display()),
        },
        Err(e) => CheckResult {
            name: "reflink",
            status: "warn",
            detail: format!(
                "FICLONE unavailable on {} ({e}); every external build will sparse-copy the ~7 GiB base disk (dyld shared cache) instead of cloning it",
                cfg.state_dir.display()
            ),
        },
    });

    // 4. unprivileged_userfaultfd
    let uffd = sys::supports_unprivileged_userfaultfd();
    checks.push(CheckResult {
        name: "userfaultfd",
        status: if uffd { "ok" } else { "warn" },
        detail: if uffd {
            "vm.unprivileged_userfaultfd=1 (ondemand lazy snapshot restore enabled)".into()
        } else {
            "vm.unprivileged_userfaultfd!=1 (snapshot restore will use copy mode)".into()
        },
    });

    // 5. Daemon reachability & provisioning phase (checked early so artifact
    // checks can distinguish in-progress async provisioning from missing files)
    let daemon_status_res = rpc::rpc_call(
        &cfg.control_socket,
        &JsonValue::object([("op", JsonValue::from("status"))]),
        Duration::from_secs(2),
    );
    let daemon_provisioning = daemon_status_res
        .as_ref()
        .ok()
        .and_then(|st| st.get_str("provisioning_phase"))
        .map(|p| p != "ready" && p != "failed")
        .unwrap_or(false);

    // 6. Base disk image, KernelCollection & GPT root UUID
    let disk_path = cfg.resolved_disk_path();
    checks.push(match fs::metadata(&disk_path) {
        Ok(m) if m.len() > 0 => CheckResult {
            name: "disk_image",
            status: "ok",
            detail: format!(
                "{} ({:.2} GiB)",
                disk_path.display(),
                m.len() as f64 / (1024.0 * 1024.0 * 1024.0)
            ),
        },
        _ if daemon_provisioning => CheckResult {
            name: "disk_image",
            status: "warn",
            detail: format!(
                "daemon is currently provisioning {} (check 'orchard status')",
                disk_path.display()
            ),
        },
        _ => CheckResult {
            name: "disk_image",
            status: "fail",
            detail: format!("missing or empty base disk: {}", disk_path.display()),
        },
    });

    let kc_path = cfg.resolved_kc_path();
    checks.push(match fs::metadata(&kc_path) {
        Ok(m) if m.len() > 0 => CheckResult {
            name: "kernel_collection",
            status: "ok",
            detail: format!(
                "{} ({:.1} MiB)",
                kc_path.display(),
                m.len() as f64 / (1024.0 * 1024.0)
            ),
        },
        _ if daemon_provisioning => CheckResult {
            name: "kernel_collection",
            status: "warn",
            detail: format!(
                "daemon is currently fetching {} (check 'orchard status')",
                kc_path.display()
            ),
        },
        _ => CheckResult {
            name: "kernel_collection",
            status: "fail",
            detail: format!("missing or empty kernel collection: {}", kc_path.display()),
        },
    });

    checks.push(match cfg.effective_root_uuid() {
        Ok(u) => CheckResult {
            name: "root_uuid",
            status: "ok",
            detail: format!(
                "{u} ({})",
                if cfg.root_uuid.is_some() {
                    "configured"
                } else {
                    "auto-detected from GPT"
                }
            ),
        },
        Err(_) if daemon_provisioning => CheckResult {
            name: "root_uuid",
            status: "warn",
            detail: "pending disk image provisioning".into(),
        },
        Err(e) => CheckResult {
            name: "root_uuid",
            status: "fail",
            detail: e,
        },
    });

    // 7. Guest kernel & base initrd
    checks.push(if cfg.tools.guest_kernel.is_file() {
        CheckResult {
            name: "guest_kernel",
            status: "ok",
            detail: cfg.tools.guest_kernel.display().to_string(),
        }
    } else {
        CheckResult {
            name: "guest_kernel",
            status: "fail",
            detail: format!("missing guest_kernel: {}", cfg.tools.guest_kernel.display()),
        }
    });

    checks.push(if cfg.tools.guest_base_initrd.is_file() {
        CheckResult {
            name: "guest_base_initrd",
            status: "ok",
            detail: cfg.tools.guest_base_initrd.display().to_string(),
        }
    } else {
        CheckResult {
            name: "guest_base_initrd",
            status: "fail",
            detail: format!(
                "missing guest_base_initrd: {}",
                cfg.tools.guest_base_initrd.display()
            ),
        }
    });

    // 7. Snapshot freshness
    let fp = cfg.snapshot_fingerprint();
    let snap_dir = cfg.snapshot_dir();
    let snap_status = match cfg.mode {
        Mode::ExternalBuilder => match external_builder::read_snapshot_meta(&snap_dir) {
            Some(m) if m.fingerprint == fp => ("ok", format!("fresh at {}", snap_dir.display())),
            Some(_) => (
                "warn",
                format!("stale snapshot at {} (run 'orchard snapshot')", snap_dir.display()),
            ),
            None => (
                "warn",
                format!("no snapshot at {} (run 'orchard snapshot')", snap_dir.display()),
            ),
        },
        Mode::SshNg => {
            let meta = fs::read_to_string(snap_dir.join("meta")).ok();
            match meta {
                Some(m) if m.trim() == fp && snap_dir.join("vm/config.json").is_file() => {
                    ("ok", format!("fresh at {}", snap_dir.display()))
                }
                Some(_) => (
                    "warn",
                    format!("stale snapshot at {} (run 'orchard snapshot')", snap_dir.display()),
                ),
                None => (
                    "warn",
                    format!("no snapshot at {}", snap_dir.display()),
                ),
            }
        }
    };
    checks.push(CheckResult {
        name: "snapshot",
        status: snap_status.0,
        detail: snap_status.1,
    });

    // 8. Control socket reachability & provisioning status
    checks.push(match daemon_status_res {
        Ok(st) => {
            let phase = st.get_str("provisioning_phase").unwrap_or("ready");
            let detail = st.get_str("provisioning_detail").unwrap_or("");
            if phase == "failed" {
                CheckResult {
                    name: "control_socket",
                    status: "fail",
                    detail: format!("daemon provisioning failed: {detail}"),
                }
            } else if phase != "ready" {
                CheckResult {
                    name: "control_socket",
                    status: "warn",
                    detail: format!(
                        "daemon reachable at {} (initializing: {phase} - {detail})",
                        cfg.control_socket.display()
                    ),
                }
            } else {
                CheckResult {
                    name: "control_socket",
                    status: "ok",
                    detail: format!("daemon reachable and ready at {}", cfg.control_socket.display()),
                }
            }
        }
        Err(e) => CheckResult {
            name: "control_socket",
            status: "warn",
            detail: format!("daemon not reachable at {} ({e})", cfg.control_socket.display()),
        },
    });

    // 9. Nix config check
    let nix_conf = fs::read_to_string("/etc/nix/nix.conf").unwrap_or_default();
    let nix_check = match cfg.mode {
        Mode::ExternalBuilder => {
            if nix_conf.contains("external-builders") && nix_conf.contains("aarch64-darwin") {
                ("ok", "/etc/nix/nix.conf configures external-builders for aarch64-darwin".into())
            } else {
                (
                    "warn",
                    "/etc/nix/nix.conf does not appear to register aarch64-darwin external-builders".into(),
                )
            }
        }
        Mode::SshNg => {
            if nix_conf.contains("builders") || Path::new("/etc/nix/machines").is_file() {
                ("ok", "Nix remote builder configuration detected".into())
            } else {
                ("warn", "no Nix buildMachines / /etc/nix/machines detected".into())
            }
        }
    };
    checks.push(CheckResult {
        name: "nix_config",
        status: nix_check.0,
        detail: nix_check.1,
    });

    let has_failure = checks.iter().any(|c| c.status == "fail");

    if as_json {
        let items: Vec<JsonValue> = checks
            .iter()
            .map(|c| {
                JsonValue::object([
                    ("name", JsonValue::from(c.name)),
                    ("status", JsonValue::from(c.status)),
                    ("detail", JsonValue::from(c.detail.as_str())),
                ])
            })
            .collect();
        let report = JsonValue::object([
            ("ok", JsonValue::from(!has_failure)),
            ("mode", JsonValue::from(cfg.mode.as_str())),
            ("checks", JsonValue::Array(items)),
        ]);
        println!("{}", report.to_string_pretty());
    } else {
        println!("orchard doctor ({}):", cfg.mode.as_str());
        for c in &checks {
            let tag = match c.status {
                "ok" => "[OK]  ",
                "warn" => "[WARN]",
                _ => "[FAIL]",
            };
            println!("  {tag} {:<18} {}", c.name, c.detail);
        }
    }

    if has_failure { 1 } else { 0 }
}

fn guard_standalone_root_state_dir(
    cfg: &Config,
    cmd_name: &str,
    force_standalone: bool,
) -> Result<(), String> {
    if sys::effective_uid() == 0 && !force_standalone {
        if let Ok(meta) = fs::metadata(&cfg.state_dir) {
            let owner_uid = meta.uid();
            if owner_uid != 0 {
                return Err(format!(
                    "refusing to run standalone '{cmd_name}' as root against state_dir {} owned by uid {owner_uid} (would poison file ownership for nix-orchard.service). Run via 'orchard daemon' or as the state_dir owner (e.g. `sudo -u nix-orchard orchard {cmd_name}`), or pass --force-standalone to override",
                    cfg.state_dir.display()
                ));
            }
        }
    }
    Ok(())
}

fn cmd_snapshot(cfg: &Config, args: &[String], as_json: bool) -> i32 {
    if cfg.backend != Backend::CloudHypervisor {
        eprintln!("orchard snapshot: requires backend = 'cloud-hypervisor'");
        return 1;
    }

    let mut debug = false;
    let mut force_standalone = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--debug" => {
                debug = true;
                i += 1;
            }
            "--force-standalone" => {
                force_standalone = true;
                i += 1;
            }
            other => {
                eprintln!("orchard snapshot: unknown argument '{other}'");
                return 2;
            }
        }
    }

    // Always delegate to running daemon first (including --debug) so files in
    // state_dir are written with the daemon's UID and coordinated with active builds.
    let req = JsonValue::object([
        ("op", JsonValue::from("snapshot")),
        ("debug", JsonValue::from(debug)),
    ]);
    match rpc::rpc_call(&cfg.control_socket, &req, Duration::from_secs(900)) {
        Ok(data) => {
            if as_json {
                println!("{}", data.to_string_pretty());
            } else {
                println!(
                    "Warm snapshot captured at {}",
                    data.get_str("snapshot_dir").unwrap_or("?")
                );
            }
            return 0;
        }
        Err(e) if !e.is_unavailable() => {
            eprintln!("orchard snapshot: {e}");
            return 1;
        }
        Err(_) => {}
    }

    // Standalone execution when daemon is not running
    if let Err(e) = guard_standalone_root_state_dir(cfg, "snapshot", force_standalone) {
        eprintln!("orchard snapshot: {e}");
        return 1;
    }

    match cfg.mode {
        Mode::ExternalBuilder => {
            match capture::capture_external_snapshot(cfg, debug) {
                Ok(data) => {
                    if as_json {
                        println!("{}", data.to_string_pretty());
                    }
                    0
                }
                Err(e) => {
                    eprintln!("orchard snapshot: {e}");
                    1
                }
            }
        }
        Mode::SshNg => {
            eprintln!("orchard snapshot: daemon is not running at {}; start nix-orchard.service to capture an ssh-ng snapshot", cfg.control_socket.display());
            1
        }
    }
}

fn cmd_sleep(cfg: &Config, args: &[String], as_json: bool) -> i32 {
    let force = args.iter().any(|a| a == "--force");
    let req = JsonValue::object([
        ("op", JsonValue::from("sleep")),
        ("force", JsonValue::from(force)),
    ]);
    match rpc::rpc_call(&cfg.control_socket, &req, Duration::from_secs(15)) {
        Ok(data) => {
            if as_json {
                println!("{}", data.to_string_pretty());
            } else {
                println!("Ephemeral VM put to sleep.");
            }
            0
        }
        Err(e) => {
            eprintln!("orchard sleep: {e}");
            1
        }
    }
}

fn cmd_test(cfg: &Config, args: &[String]) -> i32 {
    let attr = args
        .first()
        .map(String::as_str)
        .unwrap_or("nixpkgs#legacyPackages.aarch64-darwin.hello");

    let mut cmd = Command::new(&cfg.tools.nix);
    match cfg.mode {
        Mode::SshNg => {
            eprintln!(">>> Dispatching ssh-ng aarch64-darwin build: {attr}");
            cmd.args([
                "build",
                "--builders",
                &format!(
                    "ssh-ng://{} aarch64-darwin - {} 1 big-parallel",
                    cfg.ssh.host_alias, cfg.resources.cpus
                ),
                "--max-jobs",
                "0",
                "--no-link",
                "--print-out-paths",
                attr,
            ]);
        }
        Mode::ExternalBuilder => {
            eprintln!(">>> Dispatching external-builder aarch64-darwin build: {attr}");
            cmd.args(["build", "--no-link", "--print-out-paths", attr]);
        }
    }

    match cmd.status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("orchard test: failed to invoke {}: {e}", cfg.tools.nix);
            1
        }
    }
}

fn cmd_ssh(cfg: &Config, args: &[String]) -> i32 {
    if cfg.mode != Mode::SshNg {
        eprintln!(
            "orchard ssh: unavailable in 'external-builder' mode (builds run in ephemeral headless VMs without sshd)"
        );
        return 1;
    }
    let err = Command::new(&cfg.tools.ssh)
        .arg(&cfg.ssh.host_alias)
        .args(args)
        .exec();
    eprintln!("orchard ssh: failed to exec {}: {err}", cfg.tools.ssh);
    1
}

fn cmd_ping(cfg: &Config) -> i32 {
    if cfg.mode != Mode::SshNg {
        eprintln!("orchard ping: only applicable in 'ssh-ng' mode; use 'orchard status' or 'orchard doctor' in 'external-builder' mode");
        return 1;
    }
    let st1 = Command::new(&cfg.tools.ssh)
        .args([
            "-o",
            "ConnectTimeout=90",
            "-o",
            "BatchMode=yes",
            &cfg.ssh.host_alias,
            "uname -a",
        ])
        .status();
    if !matches!(st1, Ok(s) if s.success()) {
        eprintln!("orchard ping: SSH failed for {}", cfg.ssh.host_alias);
        return 1;
    }
    let st2 = Command::new(&cfg.tools.nix)
        .args([
            "store",
            "ping",
            "--store",
            &format!("ssh-ng://{}", cfg.ssh.host_alias),
        ])
        .status();
    if !matches!(st2, Ok(s) if s.success()) {
        eprintln!("orchard ping: nix store ping failed for ssh-ng://{}", cfg.ssh.host_alias);
        return 1;
    }
    println!("OK: ssh-ng://{}", cfg.ssh.host_alias);
    0
}

fn cmd_console(cfg: &Config) -> i32 {
    sys::install_signal_handlers();
    let log_path = &cfg.console_log_file;
    if !log_path.is_file() {
        eprintln!(
            "orchard console: {} does not exist yet",
            log_path.display()
        );
        return 1;
    }
    let Ok(mut f) = File::open(log_path) else {
        eprintln!("orchard console: failed to open {}", log_path.display());
        return 1;
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut pos = len.saturating_sub(16 * 1024);
    let _ = f.seek(SeekFrom::Start(pos));
    let mut stdout = io::stdout();
    let mut buf = [0u8; 4096];

    while !sys::shutdown_requested() {
        match f.read(&mut buf) {
            Ok(0) => {
                // Check for log truncation/rotation
                if let Ok(m) = fs::metadata(log_path) {
                    if m.len() < pos {
                        if let Ok(nf) = File::open(log_path) {
                            f = nf;
                            pos = 0;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
            Ok(n) => {
                pos += n as u64;
                if stdout.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = stdout.flush();
            }
            Err(_) => break,
        }
    }
    0
}

fn cmd_fetch(cfg: &Config, args: &[String]) -> i32 {
    let mut force = false;
    let mut force_standalone = false;
    for a in args {
        match a.as_str() {
            "--force" => force = true,
            "--force-standalone" => force_standalone = true,
            other => {
                eprintln!("orchard fetch: unknown argument '{other}'");
                return 2;
            }
        }
    }
    if let Err(e) = guard_standalone_root_state_dir(cfg, "fetch", force_standalone) {
        eprintln!("orchard fetch: {e}");
        return 1;
    }
    match fetch::fetch_all_artifacts(cfg, force) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("orchard fetch: {e}");
            1
        }
    }
}

fn cmd_reset_overlay(cfg: &Config) -> i32 {
    // Check daemon state first so we never delete an overlay under a live persistent VM
    match rpc::rpc_call(
        &cfg.control_socket,
        &JsonValue::object([("op", JsonValue::from("status"))]),
        Duration::from_secs(3),
    ) {
        Ok(st) => {
            if st.get_str("mode") == Some("ssh-ng") {
                if st.get_str("lifecycle") == Some("persistent") {
                    let vm_state = st.get_str("state").unwrap_or("unknown");
                    let has_pid = st.get_u64("vm_pid").is_some();
                    if has_pid || (vm_state != "stopped" && vm_state != "failed") {
                        eprintln!(
                            "orchard reset-overlay: refusing to delete overlay while persistent VM is running (state={vm_state}); stop the service first (e.g. `systemctl stop nix-orchard`)"
                        );
                        return 1;
                    }
                } else if st.get_str("lifecycle") == Some("ephemeral") {
                    if let Err(e) = rpc::rpc_call(
                        &cfg.control_socket,
                        &JsonValue::object([
                            ("op", JsonValue::from("sleep")),
                            ("force", JsonValue::from(true)),
                        ]),
                        Duration::from_secs(10),
                    ) {
                        eprintln!("orchard reset-overlay: failed to stop ephemeral VM: {e}");
                        return 1;
                    }
                }
            }
        }
        Err(e) if e.is_unavailable() => {}
        Err(e) => {
            eprintln!("orchard reset-overlay: cannot verify daemon state ({e}); refusing to delete overlay");
            return 1;
        }
    }

    let mut removed = 0usize;
    for name in ["disk-overlay.raw", "disk-overlay.qcow2"] {
        let p = cfg.state_dir.join(name);
        if p.exists() {
            match fs::remove_file(&p) {
                Ok(()) => {
                    println!("Removed {}", p.display());
                    removed += 1;
                }
                Err(e) => {
                    eprintln!("orchard reset-overlay: failed to remove {}: {e}", p.display());
                    return 1;
                }
            }
        }
    }
    if removed == 0 {
        eprintln!(
            "orchard reset-overlay: no overlay files found in {}",
            cfg.state_dir.display()
        );
        return 1;
    }
    0
}

fn cmd_pubkey(cfg: &Config) -> i32 {
    let key = cfg.effective_ssh_key();
    let pub_path = PathBuf::from(format!("{}.pub", key.display()));
    match fs::read_to_string(&pub_path) {
        Ok(content) => {
            print!("{content}");
            0
        }
        Err(e) => {
            eprintln!(
                "orchard pubkey: public key not found at {} ({e})",
                pub_path.display()
            );
            1
        }
    }
}

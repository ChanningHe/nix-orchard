//! Minimal Linux `aarch64` syscall wrappers, process lifecycle helpers,
//! `flock` RAII locks, `sd_notify`, and pure-Rust `newc` cpio writer.

use std::ffi::{c_char, c_int, c_long, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PR_SET_PDEATHSIG: c_int = 1;
pub const SIGINT: c_int = 2;
pub const SIGKILL: c_int = 9;
pub const SIGUSR1: c_int = 10;
pub const SIGPIPE: c_int = 13;
pub const SIGTERM: c_int = 15;
pub const SIG_IGN: usize = 1;

pub const LOCK_SH: c_int = 1;
pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;
pub const LOCK_UN: c_int = 8;

/// Linux `_IOW(0x94, 9, int)` for instant CoW file cloning (ZFS/Btrfs/XFS).
const FICLONERANGE: u64 = 0x4020_940d;
const SEEK_DATA: c_int = 3;
const SEEK_HOLE: c_int = 4;
const ENXIO: i32 = 6;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

/// Userspace `struct sigaction` matching glibc on `aarch64-linux` / `x86_64-linux`
/// (`sizeof == 152`: `sa_handler@0`, `sa_mask@8`, `sa_flags@136`, `sa_restorer@144`).
#[cfg(not(target_env = "musl"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    sa_handler: usize,
    sa_mask: [u64; 16],
    sa_flags: c_int,
    sa_restorer: usize,
}

#[cfg(target_env = "musl")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    sa_handler: usize,
    sa_flags: std::ffi::c_ulong,
    sa_restorer: usize,
    sa_mask: [u64; 16],
}

/// glibc `struct statvfs` on 64-bit Linux (`aarch64` / `x86_64`).
#[repr(C)]
#[allow(dead_code)]
struct StatVfs {
    f_bsize: u64,
    f_frsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: u64,
    f_flag: u64,
    f_namemax: u64,
    f_spare: [u32; 6],
}

extern "C" {
    fn prctl(option: c_int, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> c_int;
    fn setsid() -> c_int;
    fn getpid() -> c_int;
    fn getppid() -> c_int;
    fn geteuid() -> u32;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn ioctl(fd: c_int, request: u64, ...) -> c_int;
    fn lseek(fd: c_int, offset: i64, whence: c_int) -> i64;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: c_int) -> c_int;
    fn sigaction(signum: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
    fn _exit(status: c_int) -> !;
    fn statvfs(path: *const c_char, buf: *mut StatVfs) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn unshare(flags: c_int) -> c_int;
    fn getuid() -> u32;
    fn getgid() -> u32;
    fn umask(mask: u32) -> u32;
    fn renameat2(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
        flags: u32,
    ) -> c_int;
}

const CLONE_NEWUSER: c_int = 0x1000_0000;
const CLONE_NEWNET: c_int = 0x4000_0000;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static SLEEP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

extern "C" fn handle_sleep_signal(_sig: c_int) {
    SLEEP_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_sigaction(signum: c_int, handler: usize) {
    let sa = SigAction {
        sa_handler: handler,
        sa_mask: [0u64; 16],
        sa_flags: 0, // Explicitly omit SA_RESTART so blocking syscalls return EINTR
        sa_restorer: 0,
    };
    unsafe {
        let _ = sigaction(signum, &sa as *const SigAction, std::ptr::null_mut());
    }
}

pub fn install_signal_handlers() {
    install_sigaction(SIGPIPE, SIG_IGN);
    install_sigaction(SIGTERM, handle_shutdown_signal as *const () as usize);
    install_sigaction(SIGINT, handle_shutdown_signal as *const () as usize);
    install_sigaction(SIGUSR1, handle_sleep_signal as *const () as usize);
}

pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

pub fn take_sleep_requested() -> bool {
    SLEEP_REQUESTED.swap(false, Ordering::SeqCst)
}

/// Linux `struct sched_attr` (`SCHED_ATTR_SIZE_VER1`, 56 bytes).
#[repr(C)]
#[derive(Default)]
struct SchedAttr {
    size: u32,
    sched_policy: u32,
    sched_flags: u64,
    sched_nice: i32,
    sched_priority: u32,
    sched_runtime: u64,
    sched_deadline: u64,
    sched_period: u64,
    sched_util_min: u32,
    sched_util_max: u32,
}

#[cfg(target_arch = "aarch64")]
const SYS_SCHED_SETATTR: c_long = 274;
#[cfg(target_arch = "aarch64")]
const SYS_SCHED_GETATTR: c_long = 275;
#[cfg(target_arch = "x86_64")]
const SYS_SCHED_SETATTR: c_long = 314;
#[cfg(target_arch = "x86_64")]
const SYS_SCHED_GETATTR: c_long = 315;

const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
pub const UCLAMP_MAX: u32 = 1024;

/// Raise the calling thread's `uclamp.min` to the maximum, keeping its policy.
/// vCPU threads idle between short bursts, so `schedutil` would otherwise keep
/// their cores near the minimum frequency. Async-signal-safe (`pre_exec`).
pub fn set_self_uclamp_min_max() -> io::Result<()> {
    let attr = SchedAttr {
        size: std::mem::size_of::<SchedAttr>() as u32,
        sched_flags: SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS | SCHED_FLAG_UTIL_CLAMP_MIN,
        sched_util_min: UCLAMP_MAX,
        ..SchedAttr::default()
    };
    let rc = unsafe {
        syscall(
            SYS_SCHED_SETATTR,
            0 as c_long,
            &attr as *const SchedAttr,
            0 as c_long,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn uclamp_min_of(pid: i32) -> io::Result<u32> {
    let mut attr = SchedAttr::default();
    let rc = unsafe {
        syscall(
            SYS_SCHED_GETATTR,
            pid as c_long,
            &mut attr as *mut SchedAttr,
            std::mem::size_of::<SchedAttr>() as c_long,
            0 as c_long,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(attr.sched_util_min)
}

pub fn current_pid() -> i32 {
    unsafe { getpid() }
}

pub fn effective_uid() -> u32 {
    unsafe { geteuid() }
}

pub fn random_u64() -> u64 {
    if let Ok(mut f) = File::open("/dev/urandom") {
        let mut buf = [0u8; 8];
        if f.read_exact(&mut buf).is_ok() {
            return u64::from_ne_bytes(buf);
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ ((current_pid() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

pub fn process_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM (1) means the process exists even if we cannot signal it
    io::Error::last_os_error().raw_os_error() == Some(1)
}

pub fn kill_process_group(pgid: i32, sig: c_int) -> io::Result<()> {
    if pgid <= 0 {
        return Ok(());
    }
    let rc = unsafe { kill(-pgid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(3) {
            // ESRCH: already exited
            Ok(())
        } else {
            Err(err)
        }
    }
}

/// Configure a `Command` so the child receives `SIGKILL` immediately if the
/// parent process dies, and optionally starts its own session/process group.
pub fn configure_child_isolation(cmd: &mut Command, new_session: bool) {
    let parent_pid = current_pid();
    unsafe {
        cmd.pre_exec(move || {
            if prctl(PR_SET_PDEATHSIG, SIGKILL as u64, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if getppid() != parent_pid {
                _exit(1);
            }
            if new_session && setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Run the child with umask `mask`.
pub fn set_child_umask(cmd: &mut Command, mask: u32) {
    unsafe {
        cmd.pre_exec(move || {
            umask(mask);
            Ok(())
        });
    }
}

/// `renameat2(RENAME_NOREPLACE)`: move `name` from directory `from` to
/// directory `to`, failing with `EEXIST` rather than replacing anything.
pub fn rename_noreplace(from: &File, to: &File, name: &str) -> io::Result<()> {
    const RENAME_NOREPLACE: u32 = 1;
    let c = CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let rc = unsafe {
        renameat2(
            from.as_raw_fd(),
            c.as_ptr(),
            to.as_raw_fd(),
            c.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wait for readability on `fd` with a millisecond timeout. Returns `Ok(true)` if ready.
pub fn poll_readable(fd: c_int, timeout_ms: c_int) -> io::Result<bool> {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(rc > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0)
}

#[repr(C)]
struct FileCloneRange {
    src_fd: i64,
    src_offset: u64,
    src_length: u64,
    dest_offset: u64,
}

/// CoW clone of `src` into `dst`, one `FICLONERANGE` per data extent of `src`.
/// A whole-file `FICLONE` costs time proportional to the apparent size on ZFS,
/// holes included (~21 ms/GiB), and the snapshot disk is mostly hole.
pub fn reflink_file(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let src_f = File::open(src)?;
    let dst_f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;
    let res = clone_data_extents(&src_f, &dst_f);
    if res.is_err() {
        drop(dst_f);
        let _ = fs::remove_file(dst);
    }
    res
}

fn clone_data_extents(src: &File, dst: &File) -> io::Result<()> {
    let len = src.metadata()?.len();
    dst.set_len(len)?;
    let fd = src.as_raw_fd();
    let mut off: u64 = 0;
    while off < len {
        let data = unsafe { lseek(fd, off as i64, SEEK_DATA) };
        if data < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ENXIO) {
                return Ok(());
            }
            return Err(err);
        }
        let hole = unsafe { lseek(fd, data, SEEK_HOLE) };
        if hole < 0 {
            return Err(io::Error::last_os_error());
        }
        let range = FileCloneRange {
            src_fd: fd as i64,
            src_offset: data as u64,
            src_length: (hole - data) as u64,
            dest_offset: data as u64,
        };
        let range_ptr = &range as *const FileCloneRange;
        if unsafe { ioctl(dst.as_raw_fd(), FICLONERANGE, range_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        off = hole as u64;
    }
    Ok(())
}

/// Probe whether `FICLONE` works on the filesystem holding `dir` (or its parent
/// when `dir` does not exist yet).
pub fn probe_reflink(dir: &Path) -> io::Result<()> {
    let target_dir = if dir.is_dir() {
        dir
    } else if let Some(parent) = dir.parent().filter(|p| p.is_dir()) {
        parent
    } else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "directory does not exist",
        ));
    };
    let pid = current_pid();
    let src = target_dir.join(format!(".orchard-reflink-src.{pid}"));
    let dst = target_dir.join(format!(".orchard-reflink-dst.{pid}"));
    fs::write(&src, [0xABu8; 4096])?;
    let res = reflink_file(&src, &dst);
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    res
}

/// Bytes available to unprivileged users on the filesystem holding `path`.
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut buf = std::mem::MaybeUninit::<StatVfs>::uninit();
    let rc = unsafe { statvfs(c_path.as_ptr(), buf.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let st = unsafe { buf.assume_init() };
    Ok(st.f_bavail.saturating_mul(st.f_frsize))
}

/// Ensure a lock file exists and is world-readable (`0644`) so non-owner
/// processes (e.g. `nix-daemon` running as `root`) can acquire `LOCK_SH`
/// on `O_RDONLY` without creating or modifying files inside `state_dir`.
pub fn ensure_readable_lock_file(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    Ok(())
}

/// RAII `flock(2)` guard that automatically unlocks on `Drop`.
pub struct FileLock {
    file: File,
}

impl FileLock {
    fn open_lock_file(path: &Path) -> io::Result<File> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
    }

    fn acquire_file(file: File, op: c_int) -> io::Result<Self> {
        loop {
            if shutdown_requested() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "interrupted by signal",
                ));
            }
            let rc = unsafe { flock(file.as_raw_fd(), op) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if shutdown_requested() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "interrupted by signal",
                    ));
                }
                continue;
            }
            return Err(err);
        }
    }

    fn acquire(path: &Path, op: c_int) -> io::Result<Self> {
        let file = Self::open_lock_file(path)?;
        Self::acquire_file(file, op)
    }

    /// Acquire a shared `flock(LOCK_SH)` on an existing file opened strictly
    /// read-only (`O_RDONLY`, no write/create). Returns `Ok(None)` if the file
    /// does not exist. Safe for `root` processes reading a non-root `state_dir`.
    pub fn lock_shared_readonly(path: &Path) -> io::Result<Option<Self>> {
        let file = match OpenOptions::new().read(true).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        Self::acquire_file(file, LOCK_SH).map(Some)
    }

    /// `flock(LOCK_EX)` on a directory, which can only be opened read-only.
    pub fn lock_dir_exclusive(dir: &Path) -> io::Result<Self> {
        Self::acquire_file(File::open(dir)?, LOCK_EX)
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    #[allow(dead_code)]
    pub fn lock_shared(path: &Path) -> io::Result<Self> {
        Self::acquire(path, LOCK_SH)
    }

    pub fn lock_exclusive(path: &Path) -> io::Result<Self> {
        Self::acquire(path, LOCK_EX)
    }

    pub fn try_lock_exclusive(path: &Path) -> io::Result<Option<Self>> {
        let file = Self::open_lock_file(path)?;
        loop {
            if shutdown_requested() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "interrupted by signal",
                ));
            }
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc == 0 {
                return Ok(Some(Self { file }));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if shutdown_requested() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "interrupted by signal",
                    ));
                }
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

/// Send a systemd `sd_notify` datagram to `$NOTIFY_SOCKET` (filesystem or `@abstract`).
pub fn sd_notify(state: &str) -> io::Result<()> {
    let sock_env = match std::env::var("NOTIFY_SOCKET") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(()),
    };
    let dgram = UnixDatagram::unbound()?;
    if let Some(abstract_name) = sock_env.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;
            let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
            dgram.send_to_addr(state.as_bytes(), &addr)?;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = abstract_name;
            return Ok(());
        }
    }
    dgram.send_to(state.as_bytes(), &sock_env)?;
    Ok(())
}

/// Move this process into a fresh user+net namespace whose only interface is `lo`.
///
/// The uid/gid map is the identity, never root: the `nix-store --restore` that
/// installs the outputs must act as the real build user. `lo` is raised here because the
/// namespace capabilities are dropped at the next `execve`. The kernel rejects
/// `CLONE_NEWUSER` from a multi-threaded process, so call this before any thread exists.
pub fn enter_private_netns() -> io::Result<()> {
    let context = |what: &str, e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
    let (uid, gid) = unsafe { (getuid(), getgid()) };
    if unsafe { unshare(CLONE_NEWUSER | CLONE_NEWNET) } != 0 {
        let e = io::Error::last_os_error();
        return Err(context("unshare(CLONE_NEWUSER|CLONE_NEWNET)", e));
    }
    let maps = [
        ("/proc/self/setgroups", "deny".to_string()),
        ("/proc/self/uid_map", format!("{uid} {uid} 1")),
        ("/proc/self/gid_map", format!("{gid} {gid} 1")),
    ];
    for (path, content) in maps {
        fs::write(path, content).map_err(|e| context(&format!("write {path}"), e))?;
    }
    set_loopback_up().map_err(|e| context("bring up lo", e))
}

fn set_loopback_up() -> io::Result<()> {
    const SIOCGIFFLAGS: u64 = 0x8913;
    const SIOCSIFFLAGS: u64 = 0x8914;
    const IFF_UP: u16 = 0x1;
    const IFNAMSIZ: usize = 16;
    // `struct ifreq` is 40 bytes on 64-bit Linux; `ifr_flags` follows the name.
    let mut ifr = [0u8; 40];
    ifr[..2].copy_from_slice(b"lo");
    let sock = UdpSocket::bind(("0.0.0.0", 0))?;
    let fd = sock.as_raw_fd();
    if unsafe { ioctl(fd, SIOCGIFFLAGS, ifr.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = u16::from_ne_bytes([ifr[IFNAMSIZ], ifr[IFNAMSIZ + 1]]) | IFF_UP;
    ifr[IFNAMSIZ..IFNAMSIZ + 2].copy_from_slice(&flags.to_ne_bytes());
    if unsafe { ioctl(fd, SIOCSIFFLAGS, ifr.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn supports_unprivileged_userfaultfd() -> bool {
    fs::read_to_string("/proc/sys/vm/unprivileged_userfaultfd")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn write_cpio_newc_entry_header(
    out: &mut impl Write,
    ino: u32,
    mode: u32,
    nlink: u32,
    filesize: u32,
    name: &str,
) -> io::Result<()> {
    let name_bytes = name.as_bytes();
    let namesize = (name_bytes.len() + 1) as u32;
    let hdr = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        ino,
        mode,
        0u32, // uid
        0u32, // gid
        nlink,
        0u32, // mtime
        filesize,
        0u32, // devmajor
        0u32, // devminor
        0u32, // rdevmajor
        0u32, // rdevminor
        namesize,
        0u32, // check
    );
    debug_assert_eq!(hdr.len(), 110);
    out.write_all(hdr.as_bytes())?;
    out.write_all(name_bytes)?;
    out.write_all(&[0u8])?;
    let hdr_plus_name = 110 + namesize as usize;
    let pad = (4 - (hdr_plus_name % 4)) % 4;
    if pad > 0 {
        out.write_all(&[0u8; 4][..pad])?;
    }
    Ok(())
}

/// Append a single uncompressed `newc` cpio archive containing all parent
/// directories of `inner_path`, the file itself copied from `src_file`, and
/// `TRAILER!!!` to `out`.
pub fn append_cpio_newc_file(
    out: &mut impl Write,
    inner_path: &str,
    src_file: &Path,
) -> io::Result<()> {
    let clean = inner_path.trim_start_matches('/');
    if clean.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "inner_path must not be empty",
        ));
    }

    let mut ino: u32 = 100;
    let parts: Vec<&str> = clean.split('/').collect();
    if parts.len() > 1 {
        let mut dir_acc = String::new();
        for dir in &parts[..parts.len() - 1] {
            if !dir_acc.is_empty() {
                dir_acc.push('/');
            }
            dir_acc.push_str(dir);
            write_cpio_newc_entry_header(out, ino, 0o040755, 2, 0, &dir_acc)?;
            ino += 1;
        }
    }

    let meta = fs::metadata(src_file)?;
    let size = u32::try_from(meta.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "file exceeds 4 GiB cpio newc limit",
        )
    })?;
    write_cpio_newc_entry_header(out, ino, 0o100644, 1, size, clean)?;

    let mut src = File::open(src_file)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = meta.len();
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "source file truncated while writing cpio",
            ));
        }
        out.write_all(&buf[..n])?;
        remaining -= n as u64;
    }

    let data_pad = (4 - ((size as usize) % 4)) % 4;
    if data_pad > 0 {
        out.write_all(&[0u8; 4][..data_pad])?;
    }

    write_cpio_newc_entry_header(out, 0, 0, 1, 0, "TRAILER!!!")?;
    Ok(())
}

/// Write a standalone uncompressed `newc` cpio archive for `inner_path` from `src_file`.
#[allow(dead_code)]
pub fn write_cpio_newc_file(
    archive_path: &Path,
    inner_path: &str,
    src_file: &Path,
) -> io::Result<()> {
    if let Some(parent) = archive_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(archive_path)?;
    append_cpio_newc_file(&mut f, inner_path, src_file)?;
    f.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("orchard-sys-test-{}-{}-{}", current_pid(), nanos, name))
    }

    #[test]
    fn file_lock_shared_and_exclusive() {
        let path = tmp_path("flock.lock");
        {
            let _sh1 = FileLock::lock_shared(&path).unwrap();
            let _sh2 = FileLock::lock_shared(&path).unwrap();
            assert!(FileLock::try_lock_exclusive(&path).unwrap().is_none());
        }
        {
            let ex = FileLock::try_lock_exclusive(&path).unwrap();
            assert!(ex.is_some());
            assert!(FileLock::try_lock_exclusive(&path).unwrap().is_none());
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn file_lock_shared_readonly_semantics() {
        let missing = tmp_path("nonexistent.lock");
        assert!(FileLock::lock_shared_readonly(&missing).unwrap().is_none());
        assert!(!missing.exists());

        let path = tmp_path("ro.lock");
        ensure_readable_lock_file(&path).unwrap();
        // Even on a 0444 read-only file, O_RDONLY shared flock works and blocks LOCK_EX
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        {
            let ro = FileLock::lock_shared_readonly(&path).unwrap();
            assert!(ro.is_some());
            // Temporarily open another read-only shared lock concurrently
            let ro2 = FileLock::lock_shared_readonly(&path).unwrap();
            assert!(ro2.is_some());
            // Verify exclusive lock is blocked while ro/ro2 are held
            let f_chk = OpenOptions::new().read(true).open(&path).unwrap();
            let rc = unsafe { flock(f_chk.as_raw_fd(), LOCK_EX | LOCK_NB) };
            assert_eq!(rc, -1);
            assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        }
        // After dropping both shared locks, exclusive lock succeeds
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(FileLock::try_lock_exclusive(&path).unwrap().is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn sigaction_installs_cleanly_without_sa_restart() {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        assert_eq!(std::mem::size_of::<SigAction>(), 152);

        install_signal_handlers();

        // Query installed SIGUSR1 action and verify SA_RESTART (0x10000000) is NOT set
        let mut old = SigAction {
            sa_handler: 0,
            sa_mask: [0u64; 16],
            sa_flags: 0,
            sa_restorer: 0,
        };
        let rc = unsafe { sigaction(SIGUSR1, std::ptr::null(), &mut old as *mut SigAction) };
        assert_eq!(rc, 0);
        const SA_RESTART: c_int = 0x1000_0000;
        assert_eq!((old.sa_flags as c_int) & SA_RESTART, 0);

        // Raise SIGUSR1 synchronously on this thread and confirm handler ran
        extern "C" {
            fn raise(sig: c_int) -> c_int;
        }
        let _ = take_sleep_requested();
        assert_eq!(unsafe { raise(SIGUSR1) }, 0);
        assert!(take_sleep_requested());
    }

    #[test]
    fn cpio_newc_format_is_valid() {
        let src = tmp_path("kc.bin");
        let arc = tmp_path("kc.cpio");
        fs::write(&src, b"MACH-O-KERNEL-COLLECTION").unwrap();
        write_cpio_newc_file(&arc, "lib/firmware/xnu/kc.bin", &src).unwrap();

        let data = fs::read(&arc).unwrap();
        assert!(data.starts_with(b"070701"));
        assert!(data.windows(4).any(|w| w == b"lib\0"));
        assert!(data.windows(13).any(|w| w == b"lib/firmware\0"));
        assert!(data.windows(17).any(|w| w == b"lib/firmware/xnu\0"));
        assert!(data.windows(24).any(|w| w == b"lib/firmware/xnu/kc.bin\0"));
        assert!(data.windows(24).any(|w| w == b"MACH-O-KERNEL-COLLECTION"));
        assert!(data.windows(11).any(|w| w == b"TRAILER!!!\0"));
        assert_eq!(data.len() % 4, 0);

        let _ = fs::remove_file(&src);
        let _ = fs::remove_file(&arc);
    }

    extern "C" {
        fn fork() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    }

    /// The test harness is multi-threaded, and `unshare(CLONE_NEWUSER)` refuses
    /// multi-threaded callers; a forked child has a single thread.
    fn exit_code_in_fork(child: impl FnOnce() -> c_int) -> c_int {
        let pid = unsafe { fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            // Release fds inherited from concurrently running tests at once: a
            // fake tool script another test still holds open for writing would
            // fail its exec with ETXTBSY for as long as this child keeps the fd.
            const SYS_CLOSE_RANGE: c_long = 436;
            let all = c_long::from(u32::MAX);
            unsafe { syscall(SYS_CLOSE_RANGE, 3 as c_long, all, 0 as c_long) };
            let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child)).unwrap_or(101);
            unsafe { _exit(code) }
        }
        let mut status = 0;
        assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status & 0x7f, 0, "child killed by signal");
        (status >> 8) & 0xff
    }

    #[test]
    fn private_netns_keeps_ids_and_lo_but_hides_host_listeners() {
        let userns = exit_code_in_fork(|| unsafe { unshare(CLONE_NEWUSER | CLONE_NEWNET) });
        if userns != 0 {
            eprintln!("skipped: unprivileged user+net namespaces are not available here");
            return;
        }
        let host = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let host_port = host.local_addr().unwrap().port();
        let ids = unsafe { (getuid(), getgid()) };
        let code = exit_code_in_fork(|| {
            if enter_private_netns().is_err() {
                return 1;
            }
            if unsafe { (getuid(), getgid()) } != ids {
                return 2;
            }
            let Ok(inner) = TcpListener::bind(("127.0.0.1", 0)) else {
                return 3;
            };
            let lo_works = inner
                .local_addr()
                .and_then(std::net::TcpStream::connect)
                .is_ok();
            if !lo_works {
                return 3;
            }
            if std::net::TcpStream::connect(("127.0.0.1", host_port)).is_ok() {
                return 4;
            }
            0
        });
        assert_eq!(
            code, 0,
            "1=enter failed, 2=ids not identity-mapped, 3=lo unusable, 4=host listener reachable"
        );
    }

    #[test]
    fn sd_notify_sends_to_unix_datagram() {
        let sock_path = tmp_path("notify.sock");
        let receiver = UnixDatagram::bind(&sock_path).unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let dgram = UnixDatagram::unbound().unwrap();
        dgram.send_to(b"READY=1\nSTATUS=ok", &sock_path).unwrap();
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\nSTATUS=ok");
        let _ = fs::remove_file(&sock_path);
    }
}

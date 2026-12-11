//! Clean newline-delimited JSON-RPC over Unix domain socket (`/run/nix-orchard/control.sock`).

use crate::json::{self, JsonValue};
use crate::sys;
use std::ffi::c_int;
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// Sized for `acquire_slot`, which carries up to `prewarm::MAX_RECORD_NAMES`
/// store path names of the build's inputs.
pub const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum RpcError {
    Unavailable(io::Error),
    Io(io::Error),
    Protocol(String),
    Remote(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcError::Unavailable(e) => write!(f, "control socket unavailable: {e}"),
            RpcError::Io(e) => write!(f, "control socket I/O error: {e}"),
            RpcError::Protocol(s) => write!(f, "RPC protocol error: {s}"),
            RpcError::Remote(s) => write!(f, "daemon error: {s}"),
        }
    }
}

impl RpcError {
    pub fn is_unavailable(&self) -> bool {
        matches!(self, RpcError::Unavailable(_))
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(self, RpcError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied)
    }
}

fn read_bounded_line<R: Read>(reader: R) -> io::Result<Option<String>> {
    let mut limited = BufReader::new(reader.take((MAX_RPC_LINE_BYTES + 1) as u64));
    let mut line = String::new();
    let n = limited.read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > MAX_RPC_LINE_BYTES || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("RPC line exceeded {MAX_RPC_LINE_BYTES} bytes or lacked newline termination"),
        ));
    }
    Ok(Some(line))
}

/// Bind the daemon control socket with mode `0660` (so `nix-daemon` / group
/// members can communicate with `orchard daemon`).
pub fn bind_control_socket(sock_path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if sock_path.exists() || sock_path.symlink_metadata().is_ok() {
        let _ = fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660));
    Ok(listener)
}

/// Send one newline-delimited JSON request to `sock_path` and return the `data` field on success.
pub fn rpc_call(
    sock_path: &Path,
    request: &JsonValue,
    timeout: Duration,
) -> Result<JsonValue, RpcError> {
    let deadline = Instant::now() + timeout;
    let mut stream = UnixStream::connect(sock_path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => RpcError::Unavailable(e),
        _ => RpcError::Io(e),
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(RpcError::Io)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(RpcError::Io)?;

    let mut wire = request.to_string_compact();
    wire.push('\n');
    stream.write_all(wire.as_bytes()).map_err(RpcError::Io)?;
    stream.flush().map_err(RpcError::Io)?;

    // Wait for reply in 200 ms slices so SIGTERM/SIGINT interrupts immediately
    let fd = stream.as_raw_fd();
    loop {
        if sys::shutdown_requested() {
            return Err(RpcError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "interrupted by signal",
            )));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(RpcError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for daemon reply",
            )));
        }
        let slice_ms = rem.as_millis().clamp(1, 200) as c_int;
        match sys::poll_readable(fd, slice_ms) {
            Ok(true) => break,
            Ok(false) => continue,
            Err(e) => return Err(RpcError::Io(e)),
        }
    }

    let rem = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(50));
    let _ = stream.set_read_timeout(Some(rem));

    let Some(line) = read_bounded_line(stream).map_err(RpcError::Io)? else {
        return Err(RpcError::Protocol(
            "daemon closed connection without reply".into(),
        ));
    };
    let val = json::parse(line.trim())
        .map_err(|e| RpcError::Protocol(format!("invalid JSON reply: {e}")))?;

    if val.get_bool("ok") == Some(true) {
        Ok(val.get("data").cloned().unwrap_or(JsonValue::Null))
    } else {
        let err_msg = val
            .get_str("error")
            .unwrap_or("unknown daemon error")
            .to_string();
        Err(RpcError::Remote(err_msg))
    }
}

pub fn read_rpc_request(stream: &UnixStream) -> io::Result<Option<JsonValue>> {
    let cloned = stream.try_clone()?;
    let Some(line) = read_bounded_line(cloned)? else {
        return Ok(None);
    };
    let val = json::parse(line.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(Some(val))
}

pub fn write_rpc_ok(stream: &mut UnixStream, data: JsonValue) -> io::Result<()> {
    let resp = JsonValue::object([
        ("ok", JsonValue::Bool(true)),
        ("data", data),
    ]);
    let mut wire = resp.to_string_compact();
    wire.push('\n');
    stream.write_all(wire.as_bytes())?;
    stream.flush()
}

pub fn write_rpc_err(stream: &mut UnixStream, error: &str) -> io::Result<()> {
    let resp = JsonValue::object([
        ("ok", JsonValue::Bool(false)),
        ("error", JsonValue::from(error)),
    ]);
    let mut wire = resp.to_string_compact();
    wire.push('\n');
    stream.write_all(wire.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn rpc_round_trip_ok_and_error() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("orchard-rpc-test-{}-{nanos}", sys::current_pid()));
        let sock = dir.join("control.sock");
        let listener = bind_control_socket(&sock).unwrap();

        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().unwrap();
                let req = read_rpc_request(&conn).unwrap().unwrap();
                match req.get_str("op") {
                    Some("status") => {
                        write_rpc_ok(&mut conn, JsonValue::object([("state", JsonValue::from("idle"))]))
                            .unwrap();
                    }
                    _ => {
                        write_rpc_err(&mut conn, "unknown op").unwrap();
                    }
                }
            }
        });

        let ok_res = rpc_call(
            &sock,
            &JsonValue::object([("op", JsonValue::from("status"))]),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(ok_res.get_str("state"), Some("idle"));

        let err_res = rpc_call(
            &sock,
            &JsonValue::object([("op", JsonValue::from("bogus"))]),
            Duration::from_secs(2),
        );
        assert!(matches!(err_res, Err(RpcError::Remote(ref m)) if m == "unknown op"));

        srv.join().unwrap();
        crate::storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn rpc_rejects_oversized_and_unterminated_lines() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "orchard-rpc-limit-{}-{nanos}",
            sys::current_pid()
        ));
        let sock = dir.join("control.sock");
        let listener = bind_control_socket(&sock).unwrap();

        let srv = thread::spawn(move || {
            // 1. Oversized request (> 64 KiB)
            let (conn1, _) = listener.accept().unwrap();
            let err1 = read_rpc_request(&conn1).unwrap_err();
            assert_eq!(err1.kind(), io::ErrorKind::InvalidData);

            // 2. Unterminated request (EOF without '\n')
            let (conn2, _) = listener.accept().unwrap();
            let err2 = read_rpc_request(&conn2).unwrap_err();
            assert_eq!(err2.kind(), io::ErrorKind::InvalidData);

            // 3. Valid request, server returns oversized reply (> 64 KiB)
            let (mut conn3, _) = listener.accept().unwrap();
            let _ = read_rpc_request(&conn3).unwrap().unwrap();
            let big = "x".repeat(MAX_RPC_LINE_BYTES + 128);
            let _ = conn3.write_all(format!("{{\"ok\":true,\"data\":\"{big}\"}}\n").as_bytes());
        });

        // Send oversized request
        {
            let mut c1 = UnixStream::connect(&sock).unwrap();
            let big = vec![b'a'; MAX_RPC_LINE_BYTES + 256];
            let _ = c1.write_all(&big);
            let _ = c1.write_all(b"\n");
        }

        // Send unterminated request
        {
            let mut c2 = UnixStream::connect(&sock).unwrap();
            c2.write_all(b"{\"op\":\"status\"}").unwrap();
        }

        // Client receives oversized reply
        let res3 = rpc_call(
            &sock,
            &JsonValue::object([("op", JsonValue::from("status"))]),
            Duration::from_secs(2),
        );
        assert!(matches!(res3, Err(RpcError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData));

        srv.join().unwrap();
        crate::storage::make_writable_and_remove_all(&dir);
    }
}

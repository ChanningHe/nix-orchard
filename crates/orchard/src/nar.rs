//! NAR serialisation of trusted host paths (build inputs and the build
//! directory), byte-identical to `nix-store --dump` (Nix 2.35.6,
//! `src/libutil/archive.cc`). The limits are the stream wire format's, shared
//! with the guest's encoder and decoder, so whatever this writes the guest accepts.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const MAX_NAME: usize = 255;
const MAX_TARGET: usize = 4095;
/// Nix's `narMaxDepth`; the root is depth 0.
const MAX_DEPTH: usize = 64;
const S_IXUSR: u32 = 0o100;

/// Write the NAR of `path` to `out`. Returns the first entry whose name is not
/// ASCII: HFSX stores names in NFD, so the guest may see that name differently.
pub fn dump<W: Write>(path: &Path, out: &mut W) -> io::Result<Option<PathBuf>> {
    let mut non_ascii = None;
    put_str(out, b"nix-archive-1")?;
    dump_node(path, 0, out, &mut non_ascii)?;
    Ok(non_ascii)
}

fn put_str<W: Write>(out: &mut W, b: &[u8]) -> io::Result<()> {
    out.write_all(&(b.len() as u64).to_le_bytes())?;
    out.write_all(b)?;
    put_padding(out, b.len() as u64)
}

fn put_padding<W: Write>(out: &mut W, len: u64) -> io::Result<()> {
    out.write_all(&[0u8; 8][..((8 - len % 8) % 8) as usize])
}

fn invalid(path: &Path, what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {what}", path.display()),
    )
}

fn with_path(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

fn dump_node<W: Write>(
    path: &Path,
    depth: usize,
    out: &mut W,
    non_ascii: &mut Option<PathBuf>,
) -> io::Result<()> {
    if depth >= MAX_DEPTH {
        return Err(invalid(path, "nested deeper than a NAR may be"));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| with_path(path, e))?;
    let ft = meta.file_type();
    put_str(out, b"(")?;
    put_str(out, b"type")?;
    if ft.is_file() {
        dump_regular(path, out)?;
    } else if ft.is_symlink() {
        let target = fs::read_link(path).map_err(|e| with_path(path, e))?;
        let target = target.as_os_str().as_bytes();
        if target.is_empty() || target.len() > MAX_TARGET {
            return Err(invalid(path, "symlink target length outside 1-4095 bytes"));
        }
        put_str(out, b"symlink")?;
        put_str(out, b"target")?;
        put_str(out, target)?;
    } else if ft.is_dir() {
        put_str(out, b"directory")?;
        let mut names = Vec::new();
        for entry in fs::read_dir(path).map_err(|e| with_path(path, e))? {
            names.push(entry.map_err(|e| with_path(path, e))?.file_name());
        }
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for name in names {
            let child = path.join(&name);
            let bytes = name.as_bytes();
            if bytes.len() > MAX_NAME {
                return Err(invalid(&child, "name longer than 255 bytes"));
            }
            if non_ascii.is_none() && !bytes.is_ascii() {
                *non_ascii = Some(child.clone());
            }
            put_str(out, b"entry")?;
            put_str(out, b"(")?;
            put_str(out, b"name")?;
            put_str(out, bytes)?;
            put_str(out, b"node")?;
            dump_node(&child, depth + 1, out, non_ascii)?;
            put_str(out, b")")?;
        }
    } else {
        return Err(invalid(
            path,
            "not a regular file, symlink or directory, which a NAR cannot represent",
        ));
    }
    put_str(out, b")")
}

fn dump_regular<W: Write>(path: &Path, out: &mut W) -> io::Result<()> {
    let f = File::open(path).map_err(|e| with_path(path, e))?;
    let meta = f.metadata().map_err(|e| with_path(path, e))?;
    put_str(out, b"regular")?;
    if meta.permissions().mode() & S_IXUSR != 0 {
        put_str(out, b"executable")?;
        put_str(out, b"")?;
    }
    put_str(out, b"contents")?;
    let len = meta.len();
    out.write_all(&len.to_le_bytes())?;
    let copied = io::copy(&mut f.take(len), out).map_err(|e| with_path(path, e))?;
    if copied != len {
        return Err(invalid(path, "file shrank while it was read"));
    }
    put_padding(out, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::sha256_hex;
    use crate::storage;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "orchard-nar-{tag}-{}-{:x}",
            std::process::id(),
            crate::sys::random_u64()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_mode(path: &Path, data: &[u8], mode: u32) {
        fs::write(path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The golden value is `nix-store --dump` (Nix 2.35.6) of this tree: byte
    /// order of names (`B` before `a.txt`), executability from `S_IXUSR` only
    /// (0744 is executable, 0611 is not), contents of 6 and 8 bytes, an empty
    /// directory and a symlink.
    #[test]
    fn dump_matches_nix_store_dump() {
        let dir = tmp_dir("golden");
        let t = dir.join("t");
        fs::create_dir_all(t.join("bin")).unwrap();
        fs::create_dir_all(t.join("empty")).unwrap();
        write_mode(&t.join("a.txt"), b"hello\n", 0o644);
        write_mode(&t.join("B"), b"upper", 0o644);
        write_mode(&t.join("z"), b"12345678", 0o644);
        write_mode(&t.join("bin/run"), b"#!/bin/sh\n", 0o755);
        write_mode(&t.join("bin/x744"), b"x", 0o744);
        write_mode(&t.join("bin/x611"), b"y", 0o611);
        symlink("a.txt", t.join("link")).unwrap();

        let mut nar = Vec::new();
        dump(&t, &mut nar).unwrap();
        assert_eq!(nar.len(), 1848);
        assert_eq!(
            sha256_hex(&nar),
            "f4b5b7d6d613ac3306a3dd83ab89373a5f7bb6d0a8e4bcebaf2698d38c6273f2"
        );
        storage::make_writable_and_remove_all(&dir);
    }

    #[test]
    fn dump_refuses_a_socket() {
        let dir = tmp_dir("sock");
        let _sock = UnixListener::bind(dir.join("s")).unwrap();
        let err = dump(&dir, &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        storage::make_writable_and_remove_all(&dir);
    }
}

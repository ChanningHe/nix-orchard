//! Install the declared outputs of a verified OUT stream into the real store
//! (design.md, "Wire format (v1)", "host 收 OUT"): each NAR goes through
//! `nix-store --restore` into a private staging directory inside the store,
//! then `renameat2(RENAME_NOREPLACE)` moves it into place. Any failure removes
//! everything this call put into the store. NAR cannot carry setuid bits,
//! owners or xattrs, and umask 022 rules out group/other write, so the
//! restored tree needs no permission pass.

use crate::storage;
use crate::stream::OutStream;
use crate::sys::{self, FileLock};
use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct Installed {
    pub nar_bytes: u64,
}

/// The staging directory, removed with whatever it still holds on drop. The
/// lock keeps Nix's GC away while it exists; after a `kill -9` the GC reclaims it.
struct Staging {
    path: PathBuf,
    lock: FileLock,
}

impl Staging {
    fn create(real_store: &Path) -> Result<Self, String> {
        let path = real_store.join(format!("tmp-orchard-{:016x}", sys::random_u64()));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("cannot create staging directory {}: {e}", path.display()))?;
        match FileLock::lock_dir_exclusive(&path) {
            Ok(lock) => Ok(Self { path, lock }),
            Err(e) => {
                storage::make_writable_and_remove_all(&path);
                Err(format!("cannot lock {}: {e}", path.display()))
            }
        }
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        storage::make_writable_and_remove_all(&self.path);
    }
}

fn restore(nix_store: &str, dest: &Path, out: &OutStream, e: &crate::stream::OutEntry) -> Result<(), String> {
    let mut cmd = Command::new(nix_store);
    cmd.args(["--option", "use-case-hack", "false", "--restore"])
        .arg(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    sys::configure_child_isolation(&mut cmd, false);
    sys::set_child_umask(&mut cmd, 0o022);
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("cannot run {nix_store}: {err}"))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let fed = out
        .blob(e)
        .and_then(|mut blob| io::copy(&mut blob, &mut stdin));
    drop(stdin);
    let status = child
        .wait()
        .map_err(|err| format!("waiting for {nix_store}: {err}"))?;
    match fed {
        // nix-store stops reading at the end of the NAR; bytes after it are ignored.
        Err(err) if err.kind() != io::ErrorKind::BrokenPipe => {
            return Err(format!("feeding the NAR of {} to nix-store: {err}", e.name));
        }
        _ => {}
    }
    if !status.success() {
        return Err(format!("nix-store --restore rejected the NAR of {} ({status})", e.name));
    }
    Ok(())
}

/// Install every name of `outputs` that the OUT index holds. Names the index
/// holds beyond `outputs` are ignored; outputs it lacks are skipped and left
/// for Nix to report as missing.
pub fn install(
    nix_store: &str,
    real_store: &Path,
    outputs: &[String],
    out: &OutStream,
) -> Result<Installed, String> {
    let store = File::open(real_store)
        .map_err(|e| format!("cannot open {}: {e}", real_store.display()))?;
    let staging = Staging::create(real_store)?;
    let mut found = Vec::new();
    let mut nar_bytes = 0;
    for name in outputs {
        let Some(e) = out.entries.iter().find(|e| &e.name == name) else {
            continue;
        };
        restore(nix_store, &staging.path.join(name), out, e)?;
        found.push(name);
        nar_bytes += e.len;
    }
    let mut moved = Vec::new();
    for name in &found {
        if let Err(e) = sys::rename_noreplace(staging.lock.file(), &store, name) {
            for m in moved {
                storage::make_writable_and_remove_all(&real_store.join(m));
            }
            return Err(format!(
                "cannot move output {name} into {}: {e}",
                real_store.display()
            ));
        }
        moved.push(name);
    }
    Ok(Installed { nar_bytes })
}

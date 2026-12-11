//! dyld closure pre-warming for the external-builder warm snapshot.
//!
//! The daemon records the `inputPaths` of recent external builds. At capture
//! time the paths seen in at least `MIN_OCCURRENCES` of them, restricted to
//! input-addressed paths carrying a signature by a trusted key, are sent to the
//! capture guest, which builds a dyld closure for every Mach-O executable they
//! ship before the snapshot is taken.

use crate::json::{self, JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const STORE_DIR: &str = "/nix/store";
const HISTORY_FILE: &str = "prewarm-history.json";
const HISTORY_RECORDS: usize = 32;
pub const MAX_RECORD_NAMES: usize = 8192;
/// JSON budget for the names one build reports, half the control socket's
/// request line limit (`rpc::MAX_RPC_LINE_BYTES`).
const MAX_RECORD_BYTES: usize = 512 * 1024;
const MIN_OCCURRENCES: usize = 2;
/// Budget for the FWARM frame; the guest agent rejects frames over 64 KiB.
const FWARM_FRAME_BUDGET: usize = 60 * 1024;
const FWARM_NFS_PORTS: &str = "20490 20491";
const NIX_BASE32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
const MAX_NAME_LEN: usize = 211;

pub fn history_path(state_dir: &Path) -> PathBuf {
    state_dir.join(HISTORY_FILE)
}

/// `<32 nix-base32 hash chars>-<name>` with Nix's store path name alphabet, so a
/// recorded name can never address anything outside `/nix/store/<name>`.
pub fn is_store_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() < 34 || b.len() > MAX_NAME_LEN || b[32] != b'-' {
        return false;
    }
    let hash_ok = b[..32].iter().all(|c| NIX_BASE32.contains(c));
    let rest = &b[33..];
    let name_ok = rest[0] != b'.'
        && rest
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"+-._?=".contains(c));
    hash_ok && name_ok
}

/// The store names among a build's input paths that it reports to the daemon.
/// Only valid store names (no JSON escaping), and only as many as fit both
/// limits: a longer list just records less history.
pub fn record_names(input_paths: &[String]) -> Vec<&str> {
    let prefix = format!("{STORE_DIR}/");
    let mut bytes = 0;
    input_paths
        .iter()
        .filter_map(|p| p.strip_prefix(&prefix))
        .filter(|n| is_store_name(n))
        .take_while(|n| {
            bytes += n.len() + 3;
            bytes <= MAX_RECORD_BYTES
        })
        .take(MAX_RECORD_NAMES)
        .collect()
}

/// Store names of the last `HISTORY_RECORDS` external builds, oldest first.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct History {
    records: Vec<Vec<String>>,
}

impl History {
    pub fn push(&mut self, names: &[&str]) {
        let set: BTreeSet<&str> = names
            .iter()
            .copied()
            .filter(|n| is_store_name(n))
            .take(MAX_RECORD_NAMES)
            .collect();
        self.records
            .push(set.into_iter().map(String::from).collect());
        let excess = self.records.len().saturating_sub(HISTORY_RECORDS);
        self.records.drain(..excess);
    }

    /// Names present in at least `MIN_OCCURRENCES` records, most frequent first.
    pub fn hot_set(&self) -> Vec<String> {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for rec in &self.records {
            for n in rec {
                *counts.entry(n.as_str()).or_default() += 1;
            }
        }
        let mut hot: Vec<(&str, usize)> = counts
            .into_iter()
            .filter(|&(_, c)| c >= MIN_OCCURRENCES)
            .collect();
        hot.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        hot.into_iter().map(|(n, _)| n.to_string()).collect()
    }

    fn to_json(&self) -> JsonValue {
        let records: Vec<JsonValue> = self
            .records
            .iter()
            .map(|r| JsonValue::from(r.clone()))
            .collect();
        JsonValue::object([
            ("version", JsonValue::from(1)),
            ("records", JsonValue::Array(records)),
        ])
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        if v.get_u32("version") != Some(1) {
            return None;
        }
        let mut h = History::default();
        for rec in v.get_array("records")? {
            let names: Vec<&str> = rec.as_array()?.iter().filter_map(|n| n.as_str()).collect();
            h.push(&names);
        }
        Some(h)
    }
}

/// A missing or unreadable history is an empty one: pre-warming is an optimisation.
pub fn load_history(state_dir: &Path) -> History {
    let path = history_path(state_dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return History::default();
    };
    match json::parse(&raw).ok().and_then(|v| History::from_json(&v)) {
        Some(h) => h,
        None => {
            eprintln!(
                "orchard(prewarm): WARN: ignoring malformed {}",
                path.display()
            );
            History::default()
        }
    }
}

/// Append one build's input names. Only the daemon calls this; the file lives in
/// its `0750` state dir and is replaced atomically with mode `0640`, so build
/// users (group members) can read the history but never edit it.
pub fn record_build(state_dir: &Path, names: &[&str]) -> Result<(), String> {
    let mut h = load_history(state_dir);
    h.push(names);
    let path = history_path(state_dir);
    let tmp = state_dir.join(format!(".{HISTORY_FILE}.tmp.{}", std::process::id()));
    let write = || -> io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o640)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(0o640))?;
        f.write_all(h.to_json().to_string_compact().as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &path)
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to write {}: {e}", path.display())
    })
}

/// Bisect `names` down to the members `verify` accepts. `verify` must accept a
/// group only if it accepts every member, so a rejected singleton is dropped.
pub fn trusted_subset<F: FnMut(&[String]) -> bool>(
    names: &[String],
    verify: &mut F,
) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    if verify(names) {
        return names.to_vec();
    }
    if names.len() == 1 {
        return Vec::new();
    }
    let (left, right) = names.split_at(names.len() / 2);
    let mut out = trusted_subset(left, verify);
    out.extend(trusted_subset(right, verify));
    out
}

/// Names whose `ca` is null in `nix path-info --json --json-format 1` output.
pub fn input_addressed(path_info_json: &str) -> Result<BTreeSet<String>, String> {
    let root = json::parse(path_info_json).map_err(|e| format!("nix path-info: {e}"))?;
    let obj = root
        .as_object()
        .ok_or("nix path-info: expected a JSON object")?;
    let mut out = BTreeSet::new();
    for (path, info) in obj {
        let ca = info
            .get("ca")
            .ok_or_else(|| format!("nix path-info: no 'ca' field for {path}"))?;
        let name = path
            .strip_prefix(STORE_DIR)
            .and_then(|p| p.strip_prefix('/'));
        if let (true, Some(name)) = (matches!(ca, JsonValue::Null), name) {
            out.insert(name.to_string());
        }
    }
    Ok(out)
}

fn nix_command(nix: &str, sub: &[&str]) -> Command {
    let mut cmd = Command::new(nix);
    cmd.args(["--extra-experimental-features", "nix-command"])
        .args(sub)
        // Trust only `trusted-public-keys`, not a local signing key that also
        // signs whatever this host builds.
        .args(["--option", "secret-key-files", ""])
        .stdin(Stdio::null());
    cmd
}

fn store_paths(names: &[String]) -> Vec<String> {
    names.iter().map(|n| format!("{STORE_DIR}/{n}")).collect()
}

/// Keep the input-addressed names that carry a valid signature by a key in
/// `trusted-public-keys`. Locally built (unsigned) and content-addressed paths,
/// which any store user can add with arbitrary contents, are dropped.
pub fn select_trusted(nix: &str, names: &[String]) -> Result<Vec<String>, String> {
    let present: Vec<String> = names
        .iter()
        .filter(|n| Path::new(STORE_DIR).join(n).exists())
        .cloned()
        .collect();
    if present.is_empty() {
        return Ok(Vec::new());
    }
    let out = nix_command(nix, &["path-info", "--json", "--json-format", "1"])
        .args(store_paths(&present))
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run {nix} path-info: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nix path-info failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let ia = input_addressed(&String::from_utf8_lossy(&out.stdout))?;
    let candidates: Vec<String> = present.into_iter().filter(|n| ia.contains(n)).collect();
    let mut verify = |group: &[String]| {
        nix_command(
            nix,
            &["store", "verify", "--no-contents", "--sigs-needed", "1"],
        )
        .args(store_paths(group))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    };
    Ok(trusted_subset(&candidates, &mut verify))
}

/// `FWARM <nfs> <mount> <store_export> <jobs> <prewarm_path|->`, then one guest
/// root per line. Roots that would push the frame past the guest's limit are
/// left out; returns the frame and how many roots it carries.
pub fn fwarm_command(
    store_export: &str,
    jobs: u32,
    prewarm_path: Option<&str>,
    roots: &[String],
) -> (String, usize) {
    let mut cmd = format!(
        "FWARM {FWARM_NFS_PORTS} {store_export} {jobs} {}",
        prewarm_path.filter(|p| !p.is_empty()).unwrap_or("-")
    );
    let mut used = 0;
    for name in roots {
        let line = format!("{STORE_DIR}/{name}\n");
        let sep = usize::from(used == 0);
        if cmd.len() + sep + line.len() > FWARM_FRAME_BUDGET {
            break;
        }
        if used == 0 {
            cmd.push('\n');
        }
        cmd.push_str(&line);
        used += 1;
    }
    (cmd, used)
}

/// Collect `key=value` tokens from the guest's `dyld-prewarm:` and
/// `orchard-prewarm:` report lines; a later line overrides an earlier key.
pub fn parse_report(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line
            .strip_prefix("dyld-prewarm:")
            .or_else(|| line.strip_prefix("orchard-prewarm:"))
        else {
            continue;
        };
        for tok in rest.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}

/// What `meta.json` records about the snapshot's dyld closures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewarmMeta {
    pub roots: u64,
    pub built: u64,
    pub rejected: u64,
    pub closures: u64,
    pub prewarm_ms: u64,
    /// `pass`, `fail` or `skipped`.
    pub selfcheck: String,
    pub error: Option<String>,
}

impl PrewarmMeta {
    pub fn skipped(error: Option<String>) -> Self {
        PrewarmMeta {
            roots: 0,
            built: 0,
            rejected: 0,
            closures: 0,
            prewarm_ms: 0,
            selfcheck: "skipped".into(),
            error,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("roots", JsonValue::from(self.roots)),
            ("built", JsonValue::from(self.built)),
            ("rejected", JsonValue::from(self.rejected)),
            ("closures", JsonValue::from(self.closures)),
            ("prewarm_ms", JsonValue::from(self.prewarm_ms)),
            ("selfcheck", JsonValue::from(self.selfcheck.as_str())),
            ("error", JsonValue::from(self.error.as_deref())),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        Some(PrewarmMeta {
            roots: v.get_u64("roots")?,
            built: v.get_u64("built")?,
            rejected: v.get_u64("rejected")?,
            closures: v.get_u64("closures")?,
            prewarm_ms: v.get_u64("prewarm_ms")?,
            selfcheck: v.get_str("selfcheck")?.to_string(),
            error: v.get_str("error").map(String::from),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0wr4nv5ngk78c522lwaj9pplz3ynbkya-clang-21.1.8-lib";
    const B: &str = "1vqy2528fc59p2nmrmxqvxji948n35sg-ld64-957.1";
    const C: &str = "2agdifdil7dh5b7wn8hh7s3mvlcjsaqi-cctools-binutils-darwin-wrapper-1010.6";

    #[test]
    fn hot_set_keeps_paths_seen_in_two_builds() {
        let mut h = History::default();
        h.push(&[A, B, B]);
        h.push(&[A, C]);
        assert_eq!(h.hot_set(), vec![A.to_string()]);
        h.push(&[B]);
        assert_eq!(h.hot_set(), vec![A.to_string(), B.to_string()]);
    }

    #[test]
    fn hot_set_forgets_builds_older_than_the_window() {
        let mut h = History::default();
        h.push(&[A]);
        h.push(&[A]);
        for _ in 0..HISTORY_RECORDS - 1 {
            h.push(&[B]);
        }
        assert_eq!(h.hot_set(), vec![B.to_string()]);
    }

    #[test]
    fn longest_input_list_fits_in_one_acquire_slot_request() {
        let paths: Vec<String> = (0..MAX_RECORD_NAMES * 2)
            .map(|i| {
                let hash: String = (0..32)
                    .map(|k| NIX_BASE32[(i >> (k % 16)) & 31] as char)
                    .collect();
                format!("{STORE_DIR}/{hash}-{}", "a".repeat(MAX_NAME_LEN - 33))
            })
            .collect();
        let names = record_names(&paths);
        assert!(!names.is_empty());
        let req = crate::json::JsonValue::object([
            ("op", crate::json::JsonValue::from("acquire_slot")),
            ("job_id", crate::json::JsonValue::from("ext-4294967295")),
            ("pid", crate::json::JsonValue::from(u32::MAX)),
            ("input_names", crate::json::JsonValue::from(names)),
        ]);
        assert!(req.to_string_compact().len() < crate::rpc::MAX_RPC_LINE_BYTES);
    }

    #[test]
    fn history_ignores_names_that_are_not_store_paths() {
        let mut h = History::default();
        for _ in 0..2 {
            h.push(&[
                "../../etc",
                "x-short",
                "0wr4nv5ngk78c522lwaj9pplz3ynbkya-a/b",
                "0wr4nv5ngk78c522lwaj9pplz3ynbkya-a\nb",
                A,
            ]);
        }
        assert_eq!(h.hot_set(), vec![A.to_string()]);
    }

    #[test]
    fn history_round_trips_through_state_dir() {
        let dir = std::env::temp_dir().join(format!("orchard-prewarm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        record_build(&dir, &[A, B]).unwrap();
        record_build(&dir, &[A]).unwrap();
        assert_eq!(load_history(&dir).hot_set(), vec![A.to_string()]);
        let mode = fs::metadata(history_path(&dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode & 0o022, 0, "history must not be group/other writable");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn trusted_subset_finds_exactly_the_verified_names() {
        let names: Vec<String> = (0..13).map(|i| format!("n{i}")).collect();
        let bad: BTreeSet<&str> = ["n0", "n6", "n7", "n12"].into_iter().collect();
        let mut calls = 0;
        let mut verify = |group: &[String]| {
            calls += 1;
            group.iter().all(|n| !bad.contains(n.as_str()))
        };
        let got = trusted_subset(&names, &mut verify);
        let want: Vec<String> = names
            .iter()
            .filter(|n| !bad.contains(n.as_str()))
            .cloned()
            .collect();
        assert_eq!(got, want);
        assert!(calls < names.len() * 2);
    }

    #[test]
    fn content_addressed_paths_are_not_input_addressed() {
        // `nix path-info --json --json-format 1`, Nix 2.35: `ca` is null only for
        // input-addressed paths; a CA path passes `nix store verify` unsigned.
        let raw = r#"{
          "/nix/store/0wr4nv5ngk78c522lwaj9pplz3ynbkya-clang-21.1.8-lib":{"ca":null,"signatures":["cache.nixos.org-1:x"]},
          "/nix/store/rkw22rwrig251wnvx9yircvzw36zhcbb-ca.txt":{"ca":"fixed:sha256:1rkf4qb9ywrn8ygsg4zh9g5mn2jb5a2kl6qrv7djg72ayj44gaij","signatures":["cache.nixos.org-1:x"]}
        }"#;
        let got = input_addressed(raw).unwrap();
        assert_eq!(got.into_iter().collect::<Vec<_>>(), vec![A.to_string()]);
        assert!(input_addressed("{\"/nix/store/x\": 1}").is_err());
    }

    #[test]
    fn fwarm_frame_carries_one_guest_root_per_line() {
        let roots = vec![A.to_string(), B.to_string()];
        let (cmd, used) = fwarm_command("/nix/store", 8, None, &roots);
        assert_eq!(used, 2);
        assert_eq!(
            cmd,
            format!("FWARM 20490 20491 /nix/store 8 -\n/nix/store/{A}\n/nix/store/{B}\n")
        );
        let (cmd, used) = fwarm_command("/nix/store", 8, Some("/p"), &[]);
        assert_eq!(
            (cmd.as_str(), used),
            ("FWARM 20490 20491 /nix/store 8 /p", 0)
        );
    }

    #[test]
    fn fwarm_frame_stays_under_the_guest_frame_limit() {
        let roots: Vec<String> = (0..2000)
            .map(|i| format!("{}-{i:0>150}", &A[..32]))
            .collect();
        let (cmd, used) = fwarm_command("/nix/store", 8, None, &roots);
        assert!(cmd.len() <= 64 * 1024);
        assert!(used > 0 && used < roots.len());
        assert_eq!(cmd.lines().count(), used + 1);
    }
}

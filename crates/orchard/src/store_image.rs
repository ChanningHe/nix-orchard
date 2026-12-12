//! The warm snapshot's store image (`disk0s2`).
//!
//! At capture time the hot pre-warm roots and their closures, restricted to
//! input-addressed paths signed by a trusted key, are written into the image
//! through an ordinary PUT. `meta.json` keeps the names as the manifest; a build
//! restored from that snapshot only sends the inputs the manifest lacks.

use crate::config::Config;
use crate::json::{self, JsonValue};
use crate::prewarm::{self, STORE_DIR};
use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, Stdio};

const MIB: u64 = 1 << 20;
/// Share of the image partition the NARs may fill; HFSX rounds every file up
/// to its allocation block, so the unpacked tree is larger than its NARs.
const FILL_PERCENT: u64 = 90;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    pub nar_size: u64,
    pub references: Vec<String>,
}

/// Base names to `PathInfo` from `nix path-info --json --json-format 1`.
pub fn parse_path_infos(raw: &str) -> Result<BTreeMap<String, PathInfo>, String> {
    let root = json::parse(raw).map_err(|e| format!("nix path-info: {e}"))?;
    let obj = root
        .as_object()
        .ok_or("nix path-info: expected a JSON object")?;
    let base = |p: &str| -> Option<String> {
        p.strip_prefix(STORE_DIR)
            .and_then(|p| p.strip_prefix('/'))
            .filter(|n| prewarm::is_store_name(n))
            .map(String::from)
    };
    let mut out = BTreeMap::new();
    for (path, info) in obj {
        let name = base(path).ok_or_else(|| format!("nix path-info: unexpected path {path:?}"))?;
        let nar_size = info
            .get_u64("narSize")
            .ok_or_else(|| format!("nix path-info: no narSize for {path}"))?;
        let references = info
            .get_array("references")
            .ok_or_else(|| format!("nix path-info: no references for {path}"))?
            .iter()
            .map(|r| r.as_str().and_then(base))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| format!("nix path-info: bad reference in {path}"))?;
        out.insert(
            name,
            PathInfo {
                nar_size,
                references,
            },
        );
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImagePlan {
    /// Pre-warm roots whose closure made it into the image, most used first.
    pub roots: Vec<String>,
    pub names: BTreeSet<String>,
    pub nar_bytes: u64,
    /// Roots left out because the image was full.
    pub dropped_roots: usize,
}

fn closure<'a>(root: &'a str, infos: &'a BTreeMap<String, PathInfo>) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(n) = todo.pop() {
        if !seen.insert(n) {
            continue;
        }
        if let Some(info) = infos.get(n) {
            todo.extend(info.references.iter().map(String::as_str));
        }
    }
    seen
}

/// Take `roots` in order with their closures' `trusted` members until the next
/// one would push the NARs past `budget`; that root and every later one are
/// left out whole, so each root in the plan has its whole trusted closure.
pub fn plan(
    roots: &[String],
    infos: &BTreeMap<String, PathInfo>,
    trusted: &BTreeSet<String>,
    budget: u64,
) -> ImagePlan {
    let mut out = ImagePlan::default();
    for (i, root) in roots.iter().enumerate() {
        if !trusted.contains(root) || !infos.contains_key(root) {
            continue;
        }
        let new: Vec<&str> = closure(root, infos)
            .into_iter()
            .filter(|n| trusted.contains(*n) && !out.names.contains(*n))
            .collect();
        let bytes: u64 = new
            .iter()
            .filter_map(|n| infos.get(*n))
            .map(|i| i.nar_size)
            .sum();
        if out.nar_bytes + bytes > budget {
            out.dropped_roots = roots[i..].iter().filter(|r| trusted.contains(*r)).count();
            break;
        }
        out.nar_bytes += bytes;
        out.names.extend(new.into_iter().map(String::from));
        out.roots.push(root.clone());
    }
    out
}

fn path_infos(nix: &str, names: &[String]) -> Result<BTreeMap<String, PathInfo>, String> {
    let out = Command::new(nix)
        .args(["--extra-experimental-features", "nix-command"])
        .args(["path-info", "--recursive", "--json", "--json-format", "1"])
        .args(names.iter().map(|n| format!("{STORE_DIR}/{n}")))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run {nix} path-info: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "nix path-info --recursive failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    parse_path_infos(&String::from_utf8_lossy(&out.stdout))
}

/// The image for `hot` (most used first): the roots `trusted` accepts, with
/// their closures from `path_infos` restricted to members `trusted` accepts,
/// within `budget` bytes of NAR. The two functions are the Nix boundary.
pub fn select_image<P, T>(
    hot: &[String],
    budget: u64,
    path_infos: P,
    trusted: T,
) -> Result<ImagePlan, String>
where
    P: Fn(&[String]) -> Result<BTreeMap<String, PathInfo>, String>,
    T: Fn(&[String]) -> Result<Vec<String>, String>,
{
    if hot.is_empty() {
        return Ok(ImagePlan::default());
    }
    let roots = trusted(hot)?;
    if roots.is_empty() {
        return Ok(ImagePlan::default());
    }
    let infos = path_infos(&roots)?;
    let deps: Vec<String> = infos
        .keys()
        .filter(|n| !roots.contains(n))
        .cloned()
        .collect();
    let mut signed: BTreeSet<String> = trusted(&deps)?.into_iter().collect();
    signed.extend(roots.iter().cloned());
    let p = plan(&roots, &infos, &signed, budget);
    eprintln!(
        "orchard(snap): store image: {} hot paths, {} trusted roots, {} of {} closure paths trusted; \
         {} paths, {} MiB of NAR",
        hot.len(),
        roots.len(),
        signed.len(),
        infos.len(),
        p.names.len(),
        p.nar_bytes / MIB
    );
    if p.dropped_roots > 0 {
        eprintln!(
            "orchard(snap): WARN: store image full ({} MiB budget): left out {} of {} roots",
            budget / MIB,
            p.dropped_roots,
            roots.len()
        );
    }
    Ok(p)
}

/// The image for this capture: the trusted hot roots from the build history,
/// with their closures under the same signature filter, within the partition.
pub fn plan_for_capture(cfg: &Config) -> Result<ImagePlan, String> {
    let nix = &cfg.tools.nix;
    select_image(
        &prewarm::load_history(&cfg.state_dir).hot_set(),
        cfg.provisioning.store_image_mib * MIB / 100 * FILL_PERCENT,
        |names| path_infos(nix, names),
        |names| prewarm::select_trusted(nix, names),
    )
}

/// The `store_image` object of `meta.json`.
pub fn manifest_json(p: &ImagePlan) -> JsonValue {
    JsonValue::object([
        ("count", JsonValue::from(p.names.len())),
        ("nar_bytes", JsonValue::from(p.nar_bytes)),
        ("roots", JsonValue::from(p.roots.len())),
        ("dropped_roots", JsonValue::from(p.dropped_roots)),
        (
            "names",
            JsonValue::Array(
                p.names
                    .iter()
                    .map(|n| JsonValue::from(n.as_str()))
                    .collect(),
            ),
        ),
    ])
}

/// The names the snapshot's image holds. A snapshot from before the image was
/// filled has no `store_image` and an empty image; a malformed one is `None`,
/// since a wrong manifest would make the guest refuse every build.
pub fn manifest_from_json(v: Option<&JsonValue>) -> Option<BTreeSet<String>> {
    let Some(v) = v else {
        return Some(BTreeSet::new());
    };
    let names = v
        .get_array("names")?
        .iter()
        .map(|n| {
            n.as_str()
                .filter(|n| prewarm::is_store_name(n))
                .map(String::from)
        })
        .collect::<Option<BTreeSet<String>>>()?;
    (v.get_usize("count")? == names.len()).then_some(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(c: char) -> String {
        format!(
            "{}-{c}",
            c.to_string().repeat(32).replace(['e', 'o', 'u', 't'], "0")
        )
    }

    fn infos(edges: &[(char, u64, &[char])]) -> BTreeMap<String, PathInfo> {
        edges
            .iter()
            .map(|(c, size, refs)| {
                let info = PathInfo {
                    nar_size: *size,
                    references: refs.iter().map(|r| n(*r)).collect(),
                };
                (n(*c), info)
            })
            .collect()
    }

    fn set(cs: &[char]) -> BTreeSet<String> {
        cs.iter().map(|c| n(*c)).collect()
    }

    #[test]
    fn untrusted_closure_members_stay_out_of_the_image() {
        // a -> b -> c, a -> x; x is unsigned (built locally), c is reached through b.
        let g = infos(&[
            ('a', 1, &['b', 'x']),
            ('b', 1, &['c']),
            ('c', 1, &[]),
            ('x', 1, &['c']),
        ]);
        let p = plan(&[n('a')], &g, &set(&['a', 'b', 'c']), 100);
        assert_eq!(p.names, set(&['a', 'b', 'c']));
        assert_eq!(p.roots, vec![n('a')]);
        assert_eq!(p.nar_bytes, 3);
    }

    #[test]
    fn capture_image_takes_only_signed_roots_and_signed_closure_members() {
        // u is an unsigned hot root; s is signed, but its closure holds the unsigned x.
        let g = infos(&[
            ('u', 1, &[]),
            ('s', 1, &['x', 'c']),
            ('x', 1, &[]),
            ('c', 1, &[]),
        ]);
        let signed = set(&['s', 'c']);
        let path_infos = |names: &[String]| -> Result<BTreeMap<String, PathInfo>, String> {
            let mut out = BTreeMap::new();
            for root in names {
                for m in closure(root, &g) {
                    out.insert(m.to_string(), g[m].clone());
                }
            }
            Ok(out)
        };
        let trusted = |names: &[String]| -> Result<Vec<String>, String> {
            Ok(names
                .iter()
                .filter(|n| signed.contains(*n))
                .cloned()
                .collect())
        };
        let p = select_image(&[n('u'), n('s')], 100, path_infos, trusted).unwrap();
        assert_eq!(p.names, set(&['s', 'c']));
        assert_eq!(p.roots, vec![n('s')]);
    }

    #[test]
    fn a_full_image_drops_whole_roots_in_use_order() {
        // r1 (most used) and r2 share s; r2 alone also needs the big d.
        let g = infos(&[
            ('a', 10, &['s']),
            ('b', 10, &['s', 'd']),
            ('c', 1, &[]),
            ('s', 10, &[]),
            ('d', 50, &[]),
        ]);
        let all = set(&['a', 'b', 'c', 's', 'd']);
        let p = plan(&[n('a'), n('b'), n('c')], &g, &all, 40);
        assert_eq!(p.names, set(&['a', 's']));
        assert_eq!(p.roots, vec![n('a')]);
        assert_eq!(p.dropped_roots, 2);
        assert_eq!(p.nar_bytes, 20);
    }

    #[test]
    fn manifest_round_trips_through_meta_json() {
        let p = ImagePlan {
            roots: vec![n('a')],
            names: set(&['a', 'b']),
            nar_bytes: 7,
            dropped_roots: 0,
        };
        let raw = manifest_json(&p).to_string_pretty();
        let back = manifest_from_json(Some(&json::parse(&raw).unwrap()));
        assert_eq!(back, Some(set(&['a', 'b'])));
    }

    #[test]
    fn meta_without_a_manifest_means_an_empty_image() {
        assert_eq!(manifest_from_json(None), Some(BTreeSet::new()));
    }

    #[test]
    fn malformed_manifest_is_rejected() {
        for raw in [
            format!(r#"{{"count":2,"names":["{}"]}}"#, n('a')),
            r#"{"count":1,"names":["../etc"]}"#.to_string(),
            r#"{"count":0}"#.to_string(),
        ] {
            let v = json::parse(&raw).unwrap();
            assert_eq!(manifest_from_json(Some(&v)), None, "{raw}");
        }
    }

    #[test]
    fn path_info_json_gives_sizes_and_references() {
        // `nix path-info --recursive --json --json-format 1`, Nix 2.35.6.
        let raw = r#"{
          "/nix/store/12l0ijh5xl31wilr6y0pk4b7sk9z13ks-hello-2.12.3":{"ca":null,"narSize":113096,
            "references":["/nix/store/j79ib8jw7p73431fxkx7n9590h4kb0gx-libiconv-115.100.1"]},
          "/nix/store/j79ib8jw7p73431fxkx7n9590h4kb0gx-libiconv-115.100.1":{"ca":null,"narSize":45830800,
            "references":["/nix/store/j79ib8jw7p73431fxkx7n9590h4kb0gx-libiconv-115.100.1"]}
        }"#;
        let got = parse_path_infos(raw).unwrap();
        let hello = &got["12l0ijh5xl31wilr6y0pk4b7sk9z13ks-hello-2.12.3"];
        assert_eq!(hello.nar_size, 113096);
        assert_eq!(
            hello.references,
            vec!["j79ib8jw7p73431fxkx7n9590h4kb0gx-libiconv-115.100.1"]
        );
        assert!(parse_path_infos(r#"{"/etc/passwd":{"narSize":1,"references":[]}}"#).is_err());
    }
}

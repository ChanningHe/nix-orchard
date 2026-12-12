//! When the daemon re-captures the warm snapshot on its own.
//!
//! The store image only changes at capture time, so after a nixpkgs bump every
//! warm build sends the new stdenv closure as its delta. The daemon re-captures
//! once the image is clearly stale, and only when a capture would change it:
//! the inputs that miss must include hot roots the image planner would take.

use crate::config::ExternalBuilderConfig;

const MIB: u64 = 1 << 20;
/// Matches the hot set's rule (`prewarm::MIN_OCCURRENCES`): a single build
/// cannot make its inputs hot, so a single miss cannot change the image.
const MIN_MISSED_BUILDS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// A build counts as a miss when it sent at least this many bytes of
    /// inputs outside the image.
    pub miss_bytes: u64,
    pub min_interval_sec: u64,
    pub idle_sec: u64,
}

impl Policy {
    pub fn from_config(eb: &ExternalBuilderConfig) -> Self {
        Self {
            miss_bytes: eb.auto_refresh_miss_mib * MIB,
            min_interval_sec: eb.auto_refresh_min_interval_sec,
            idle_sec: eb.auto_refresh_idle_sec,
        }
    }
}

/// What the daemon knows at one tick. Times are epoch seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub now: u64,
    pub provisioning_ready: bool,
    pub capture_running: bool,
    pub active_builds: usize,
    /// The last build slot taken or given back, or the daemon's start.
    pub last_activity: u64,
    /// The current snapshot's creation or the last attempt to replace it,
    /// whichever is later.
    pub last_capture: u64,
    /// `image_miss_bytes` of the recent builds restored from the current snapshot.
    pub misses: Vec<u64>,
}

/// The reason to re-capture now, or `None`. `new_roots` asks the image planner
/// for the hot roots it would take that the current image lacks; it is the only
/// expensive check, so it runs last and only when every other condition holds.
pub fn should_refresh<F>(f: &Facts, p: &Policy, new_roots: F) -> Option<String>
where
    F: FnOnce() -> Vec<String>,
{
    let idle = f.now.saturating_sub(f.last_activity) >= p.idle_sec;
    let interval_over = f.now.saturating_sub(f.last_capture) >= p.min_interval_sec;
    let missed: Vec<u64> = f
        .misses
        .iter()
        .copied()
        .filter(|&m| m >= p.miss_bytes)
        .collect();
    if !f.provisioning_ready
        || f.capture_running
        || f.active_builds > 0
        || !idle
        || !interval_over
        || missed.len() < MIN_MISSED_BUILDS
    {
        return None;
    }
    let roots = new_roots();
    let first = roots.first()?;
    Some(format!(
        "{} warm builds sent >= {} MiB of inputs outside the store image (largest {} MiB); \
         {} hot roots would be added, e.g. {first}",
        missed.len(),
        p.miss_bytes / MIB,
        missed.iter().max().copied().unwrap_or(0) / MIB,
        roots.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "0c3m4rjqa8c3xvayqhp86n3y0y0xb1gv-stdenv-darwin";

    fn policy() -> Policy {
        Policy {
            miss_bytes: 256 * MIB,
            min_interval_sec: 1800,
            idle_sec: 60,
        }
    }

    /// Every condition holds, each exactly at its boundary.
    fn due() -> Facts {
        let p = policy();
        Facts {
            now: 100_000,
            provisioning_ready: true,
            capture_running: false,
            active_builds: 0,
            last_activity: 100_000 - p.idle_sec,
            last_capture: 100_000 - p.min_interval_sec,
            misses: vec![p.miss_bytes, 4 * MIB, 1300 * MIB],
        }
    }

    fn hot_root() -> Vec<String> {
        vec![ROOT.to_string()]
    }

    #[test]
    fn a_stale_image_on_an_idle_daemon_is_refreshed() {
        let reason = should_refresh(&due(), &policy(), hot_root);
        assert!(reason.is_some_and(|r| r.contains(ROOT)));
    }

    #[test]
    fn each_condition_alone_blocks_the_refresh() {
        let p = policy();
        let cases: Vec<(&str, Facts)> = vec![
            (
                "provisioning not ready",
                Facts {
                    provisioning_ready: false,
                    ..due()
                },
            ),
            (
                "a capture is running",
                Facts {
                    capture_running: true,
                    ..due()
                },
            ),
            (
                "a build is running",
                Facts {
                    active_builds: 1,
                    ..due()
                },
            ),
            (
                "idle too briefly",
                Facts {
                    last_activity: due().last_activity + 1,
                    ..due()
                },
            ),
            (
                "captured too recently",
                Facts {
                    last_capture: due().last_capture + 1,
                    ..due()
                },
            ),
            (
                "only one build missed enough",
                Facts {
                    misses: vec![p.miss_bytes - 1, 1300 * MIB],
                    ..due()
                },
            ),
        ];
        for (what, facts) in cases {
            assert_eq!(should_refresh(&facts, &p, hot_root), None, "{what}");
        }
        assert_eq!(
            should_refresh(&due(), &p, Vec::new),
            None,
            "no hot root the image lacks"
        );
    }
}

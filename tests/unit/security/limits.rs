//! Frozen security budgets (CONTRACTS.md §5, security-policy.md "Limits").

use super::support::assert_content_id;

pub const ARTIFACT_MAX: u64 = 25 * 1024 * 1024;
pub const DECOMPRESSED_MAX: u64 = 100 * 1024 * 1024;
pub const ENTRY_MAX: u64 = 8 * 1024 * 1024;
pub const MAX_ENTRIES: u64 = 500;
pub const LINE_MAX: u64 = 16 * 1024;
pub const CAPTURED_MAX: u64 = 1024 * 1024;
pub const EMITTED_MAX: u64 = 8 * 1024;
pub const RUNNER_TIMEOUT_SECS: u64 = 120;
pub const HARD_TIMEOUT_SECS: u64 = 600;
pub const MAX_SPAWNS: u64 = 20;
pub const WORKTREE_MODE: u32 = 0o700;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capped<T> {
    pub value: T,
    pub truncated: bool,
}

/// Fail-closed cap: at the limit the payload is retained but `truncated` is
/// false; above the limit the payload is shortened and `truncated` is true.
pub fn cap_bytes(len: u64, limit: u64) -> Capped<u64> {
    if len > limit {
        Capped {
            value: limit,
            truncated: true,
        }
    } else {
        Capped {
            value: len,
            truncated: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnOutcome {
    Allowed,
    Refused,
}

pub fn check_spawn_count(existing: u64) -> SpawnOutcome {
    if existing < MAX_SPAWNS {
        SpawnOutcome::Allowed
    } else {
        SpawnOutcome::Refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_byte_budgets_exact() {
        assert_eq!(ARTIFACT_MAX, 26_214_400);
        assert_eq!(DECOMPRESSED_MAX, 104_857_600);
        assert_eq!(ENTRY_MAX, 8_388_608);
        assert_eq!(LINE_MAX, 16_384);
        assert_eq!(CAPTURED_MAX, 1_048_576);
        assert_eq!(EMITTED_MAX, 8192);
    }

    #[test]
    fn frozen_count_time_and_mode_budgets_exact() {
        assert_eq!(MAX_ENTRIES, 500);
        assert_eq!(RUNNER_TIMEOUT_SECS, 120);
        assert_eq!(HARD_TIMEOUT_SECS, 600);
        assert_eq!(MAX_SPAWNS, 20);
        assert_eq!(WORKTREE_MODE, 0o700);
    }

    #[test]
    fn budget_hierarchy_is_fail_closed() {
        assert!(ENTRY_MAX < ARTIFACT_MAX);
        assert!(ARTIFACT_MAX < DECOMPRESSED_MAX);
        assert!(EMITTED_MAX < CAPTURED_MAX);
        assert!(CAPTURED_MAX < ARTIFACT_MAX);
        assert!(RUNNER_TIMEOUT_SECS < HARD_TIMEOUT_SECS);
    }

    #[test]
    fn cap_at_limit_is_not_truncated() {
        for limit in [
            ARTIFACT_MAX,
            DECOMPRESSED_MAX,
            ENTRY_MAX,
            LINE_MAX,
            CAPTURED_MAX,
            EMITTED_MAX,
        ] {
            assert_eq!(
                cap_bytes(limit, limit),
                Capped {
                    value: limit,
                    truncated: false
                }
            );
        }
    }

    #[test]
    fn cap_over_limit_always_sets_truncated() {
        for limit in [
            ARTIFACT_MAX,
            DECOMPRESSED_MAX,
            ENTRY_MAX,
            LINE_MAX,
            CAPTURED_MAX,
            EMITTED_MAX,
        ] {
            let result = cap_bytes(limit.saturating_add(1), limit);
            assert!(result.truncated, "over-limit cap must set truncated:true");
            assert_eq!(result.value, limit, "over-limit payload must be clipped");
        }
    }

    #[test]
    fn cap_zero_and_empty() {
        assert_eq!(
            cap_bytes(0, 1),
            Capped {
                value: 0,
                truncated: false
            }
        );
        assert_eq!(
            cap_bytes(2, 1),
            Capped {
                value: 1,
                truncated: true
            }
        );
    }

    #[test]
    fn spawn_budget_rejects_twenty_first_spawn() {
        for existing in 0..MAX_SPAWNS {
            assert_eq!(check_spawn_count(existing), SpawnOutcome::Allowed);
        }
        assert_eq!(check_spawn_count(MAX_SPAWNS), SpawnOutcome::Refused);
        assert_eq!(check_spawn_count(MAX_SPAWNS + 7), SpawnOutcome::Refused);
    }

    #[test]
    fn limits_are_recorded_as_content_ids() {
        // A manifest of the frozen budgets must be content-addressable.
        let manifest = format!(
            "artifact={ARTIFACT_MAX}\ndecompressed={DECOMPRESSED_MAX}\nentry={ENTRY_MAX}\nentries={MAX_ENTRIES}\nline={LINE_MAX}\ncaptured={CAPTURED_MAX}\nemitted={EMITTED_MAX}\nrunner={RUNNER_TIMEOUT_SECS}\nhard={HARD_TIMEOUT_SECS}\nspawns={MAX_SPAWNS}\nmode={WORKTREE_MODE:o}\n"
        );
        assert!(manifest.contains("mode=700"));
        assert_content_id(&format!(
            "sha256:{}",
            super::super::support::sha256_hex(manifest.as_bytes())
        ));
    }
}

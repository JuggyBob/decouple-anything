#![forbid(unsafe_code)]

//! Frozen security budgets from the master prompt and frozen security policy.
//!
//! These constants are the authority. Nothing in this module relaxes a limit,
//! and every clipped or rejected observation must set `truncated: true`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::security::error::SecurityError;

/// Maximum size of one artifact read into memory.
pub const MAX_ARTIFACT_BYTES: u64 = 25 * 1024 * 1024;
/// Maximum total decompressed size of an archive.
pub const MAX_DECOMPRESSED_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum size of a single archive entry.
pub const MAX_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum number of archive entries.
pub const MAX_ENTRIES: u64 = 500;
/// Maximum length of one text line.
pub const MAX_LINE_BYTES: u64 = 16 * 1024;
/// Maximum bytes captured from a child process.
pub const MAX_CAPTURED_BYTES: u64 = 1024 * 1024;
/// Maximum bytes emitted into a report tail.
pub const MAX_EMITTED_BYTES: u64 = 8 * 1024;
/// Runner soft timeout.
pub const RUNNER_TIMEOUT_SECS: u64 = 120;
/// Hard timeout for a runner plus its cleanup.
pub const HARD_TIMEOUT_SECS: u64 = 600;
/// Maximum number of child spawns per job.
pub const MAX_SPAWNS: u32 = 20;
/// Required mode for tool-created directories.
pub const DIRECTORY_MODE: u32 = 0o700;

pub fn runner_timeout() -> Duration {
    Duration::from_secs(RUNNER_TIMEOUT_SECS)
}

pub fn hard_timeout() -> Duration {
    Duration::from_secs(HARD_TIMEOUT_SECS)
}

/// `truncated: true` is mandatory whenever any limit clips or rejects data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Truncation {
    pub truncated: bool,
}

impl Truncation {
    pub fn from(condition: bool) -> Self {
        Self {
            truncated: condition,
        }
    }

    pub fn none() -> Self {
        Self { truncated: false }
    }
}

pub fn check_artifact_size(bytes: u64) -> Result<(), SecurityError> {
    if bytes > MAX_ARTIFACT_BYTES {
        Err(SecurityError::LimitExceeded { limit: "artifact" })
    } else {
        Ok(())
    }
}

pub fn check_decompressed_size(bytes: u64) -> Result<(), SecurityError> {
    if bytes > MAX_DECOMPRESSED_BYTES {
        Err(SecurityError::LimitExceeded {
            limit: "decompressed",
        })
    } else {
        Ok(())
    }
}

pub fn check_entry_size(bytes: u64) -> Result<(), SecurityError> {
    if bytes > MAX_ENTRY_BYTES {
        Err(SecurityError::LimitExceeded { limit: "entry" })
    } else {
        Ok(())
    }
}

pub fn check_entry_count(count: u64) -> Result<(), SecurityError> {
    if count > MAX_ENTRIES {
        Err(SecurityError::LimitExceeded { limit: "entries" })
    } else {
        Ok(())
    }
}

pub fn check_line_length(bytes: u64) -> Result<(), SecurityError> {
    if bytes > MAX_LINE_BYTES {
        Err(SecurityError::LimitExceeded { limit: "line" })
    } else {
        Ok(())
    }
}

pub fn check_captured(bytes: u64) -> Result<(), SecurityError> {
    if bytes > MAX_CAPTURED_BYTES {
        Err(SecurityError::LimitExceeded { limit: "captured" })
    } else {
        Ok(())
    }
}

pub fn check_spawns(used: u32) -> Result<(), SecurityError> {
    if used > MAX_SPAWNS {
        Err(SecurityError::SpawnBudget {
            used,
            max: MAX_SPAWNS,
        })
    } else {
        Ok(())
    }
}

pub fn check_directory_mode(mode: u32) -> Result<(), SecurityError> {
    if mode & 0o777 != DIRECTORY_MODE {
        Err(SecurityError::LimitExceeded {
            limit: "directory-mode",
        })
    } else {
        Ok(())
    }
}

/// Return the last `MAX_EMITTED_BYTES` bytes; report truncation to the caller.
pub fn emitted_tail(bytes: &[u8]) -> (&[u8], Truncation) {
    let limit = MAX_EMITTED_BYTES as usize;
    if bytes.len() <= limit {
        (bytes, Truncation::none())
    } else {
        (&bytes[bytes.len() - limit..], Truncation::from(true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_budget_values() {
        assert_eq!(MAX_ARTIFACT_BYTES, 26_214_400);
        assert_eq!(MAX_DECOMPRESSED_BYTES, 104_857_600);
        assert_eq!(MAX_ENTRY_BYTES, 8_388_608);
        assert_eq!(MAX_ENTRIES, 500);
        assert_eq!(MAX_LINE_BYTES, 16_384);
        assert_eq!(MAX_CAPTURED_BYTES, 1_048_576);
        assert_eq!(MAX_EMITTED_BYTES, 8192);
        assert_eq!(RUNNER_TIMEOUT_SECS, 120);
        assert_eq!(HARD_TIMEOUT_SECS, 600);
        assert_eq!(MAX_SPAWNS, 20);
        assert_eq!(DIRECTORY_MODE, 0o700);
    }

    #[test]
    fn limits_are_inclusive_at_the_boundary() {
        assert!(check_artifact_size(MAX_ARTIFACT_BYTES).is_ok());
        assert!(check_artifact_size(MAX_ARTIFACT_BYTES + 1).is_err());
        assert!(check_decompressed_size(MAX_DECOMPRESSED_BYTES).is_ok());
        assert!(check_decompressed_size(MAX_DECOMPRESSED_BYTES + 1).is_err());
        assert!(check_entry_size(MAX_ENTRY_BYTES).is_ok());
        assert!(check_entry_size(MAX_ENTRY_BYTES + 1).is_err());
        assert!(check_entry_count(MAX_ENTRIES).is_ok());
        assert!(check_entry_count(MAX_ENTRIES + 1).is_err());
        assert!(check_line_length(MAX_LINE_BYTES).is_ok());
        assert!(check_line_length(MAX_LINE_BYTES + 1).is_err());
        assert!(check_captured(MAX_CAPTURED_BYTES).is_ok());
        assert!(check_captured(MAX_CAPTURED_BYTES + 1).is_err());
        assert!(check_spawns(MAX_SPAWNS).is_ok());
        assert!(check_spawns(MAX_SPAWNS + 1).is_err());
    }

    #[test]
    fn emitted_tail_sets_truncation() {
        let bytes = vec![7u8; MAX_EMITTED_BYTES as usize + 1];
        let (tail, truncation) = emitted_tail(&bytes);
        assert_eq!(tail.len(), MAX_EMITTED_BYTES as usize);
        assert!(truncation.truncated);
        let (full, clean) = emitted_tail(&bytes[..MAX_EMITTED_BYTES as usize]);
        assert_eq!(full.len(), MAX_EMITTED_BYTES as usize);
        assert!(!clean.truncated);
    }

    #[test]
    fn directory_mode_is_exact() {
        assert!(check_directory_mode(0o700).is_ok());
        assert!(check_directory_mode(0o755).is_err());
    }

    #[test]
    fn durations_are_frozen() {
        assert_eq!(runner_timeout(), Duration::from_secs(120));
        assert_eq!(hard_timeout(), Duration::from_secs(600));
    }
}

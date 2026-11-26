#![forbid(unsafe_code)]

//! Byte-exact undo verification and a global, non-blocking promotion lock.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest, Sha256};

use crate::security::capability::{SafePath, WorktreeDir};
use crate::security::error::SecurityError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub sha256: String,
    pub mode: u32,
    pub is_symlink: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreStateManifest {
    pub entries: BTreeMap<String, FileEntry>,
}

impl PreStateManifest {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl Into<String>, entry: FileEntry) {
        self.entries.insert(path.into(), entry);
    }
}

pub struct GlobalPromotionLock {
    inner: Mutex<()>,
}

impl GlobalPromotionLock {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(()),
        }
    }

    /// Fail closed on contention; never wait for a promotion lock.
    pub fn try_lock(&self) -> Result<PromotionGuard<'_>, SecurityError> {
        self.inner
            .try_lock()
            .map(|guard| PromotionGuard { _guard: guard })
            .map_err(|_| SecurityError::LockContention)
    }
}

impl Default for GlobalPromotionLock {
    fn default() -> Self {
        Self::new()
    }
}

pub struct PromotionGuard<'a> {
    _guard: MutexGuard<'a, ()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoCheck {
    pub ok: bool,
    pub mismatches: Vec<String>,
}

#[cfg(unix)]
fn mode_of(metadata: &cap_std::fs::Metadata) -> u32 {
    use cap_std::fs::MetadataExt;
    metadata.mode() & 0o777
}

#[cfg(not(unix))]
fn mode_of(_metadata: &cap_std::fs::Metadata) -> u32 {
    // Windows has no POSIX mode; the tool creates 0700-equivalent private
    // directories and records the frozen sentinel for manifest comparison.
    0o700
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Compare every recorded file byte-for-byte, plus mode and symlink state.
pub fn verify_undo(
    directory: &WorktreeDir,
    manifest: &PreStateManifest,
) -> Result<UndoCheck, SecurityError> {
    let mut mismatches = Vec::new();
    for (path, expected) in &manifest.entries {
        let safe = SafePath::new(path.clone())?;
        let metadata = match directory.symlink_metadata(&safe) {
            Ok(metadata) => metadata,
            Err(_) => {
                mismatches.push(format!("missing:{path}"));
                continue;
            }
        };
        if metadata.file_type().is_symlink() || expected.is_symlink {
            mismatches.push(format!("symlink:{path}"));
            continue;
        }
        if mode_of(&metadata) != expected.mode {
            mismatches.push(format!("mode:{path}"));
        }
        let bytes = match directory.read(&safe) {
            Ok(bytes) => bytes,
            Err(_) => {
                mismatches.push(format!("unreadable:{path}"));
                continue;
            }
        };
        if hash_bytes(&bytes) != expected.sha256 {
            mismatches.push(format!("content:{path}"));
        }
    }
    Ok(UndoCheck {
        ok: mismatches.is_empty(),
        mismatches,
    })
}

/// Promotion is allowed only with the lock held and a clean undo check.
pub fn promote(_guard: &PromotionGuard<'_>, check: &UndoCheck) -> Result<(), SecurityError> {
    if check.ok {
        Ok(())
    } else {
        Err(SecurityError::Undo {
            reason: check.mismatches.join(","),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_sha256_vector() {
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn promotion_lock_is_non_blocking() {
        let lock = GlobalPromotionLock::new();
        let guard = lock.try_lock().expect("first lock");
        assert_eq!(lock.try_lock().err(), Some(SecurityError::LockContention));
        drop(guard);
        assert!(lock.try_lock().is_ok());
    }

    #[test]
    fn promote_requires_clean_undo() {
        let lock = GlobalPromotionLock::new();
        let guard = lock.try_lock().expect("lock");
        let clean = UndoCheck {
            ok: true,
            mismatches: Vec::new(),
        };
        assert!(promote(&guard, &clean).is_ok());
        let dirty = UndoCheck {
            ok: false,
            mismatches: vec!["content:a".to_owned()],
        };
        assert!(promote(&guard, &dirty).is_err());
    }
}

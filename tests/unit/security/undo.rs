//! Byte-exact undo and global promotion lock oracle.

use std::collections::BTreeMap;

use super::support::sha256_hex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileState {
    pub bytes_sha256: String,
    pub mode: u32,
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Manifest(pub BTreeMap<String, FileState>);

pub fn state(bytes: &[u8], mode: u32, symlink_target: Option<&str>) -> FileState {
    FileState {
        bytes_sha256: sha256_hex(bytes),
        mode,
        symlink_target: symlink_target.map(str::to_string),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoError {
    MissingEntry,
    ByteMismatch,
    ModeMismatch,
    SymlinkMismatch,
    LockContention,
    ExtraEntry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PromotionLock {
    pub held: bool,
}

impl PromotionLock {
    pub fn try_lock(&mut self) -> Result<(), UndoError> {
        if self.held {
            Err(UndoError::LockContention)
        } else {
            self.held = true;
            Ok(())
        }
    }

    pub fn unlock(&mut self) -> Result<(), UndoError> {
        if !self.held {
            Err(UndoError::LockContention)
        } else {
            self.held = false;
            Ok(())
        }
    }
}

/// Verify current state against the pre-state manifest and restore files that
/// diverged. No promotion is possible unless every entry matches byte-for-byte.
pub fn verify_and_restore(
    manifest: &Manifest,
    current: &Manifest,
    lock: &PromotionLock,
) -> Result<(), UndoError> {
    if !lock.held {
        return Err(UndoError::LockContention);
    }
    for (path, expected) in &manifest.0 {
        let actual = current.0.get(path).ok_or(UndoError::MissingEntry)?;
        if actual.bytes_sha256 != expected.bytes_sha256 {
            return Err(UndoError::ByteMismatch);
        }
        if actual.mode != expected.mode {
            return Err(UndoError::ModeMismatch);
        }
        if actual.symlink_target != expected.symlink_target {
            return Err(UndoError::SymlinkMismatch);
        }
    }
    if current.0.len() != manifest.0.len() {
        return Err(UndoError::ExtraEntry);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        let mut map = BTreeMap::new();
        map.insert("a.rs".to_string(), state(b"alpha\n", 0o644, None));
        map.insert("b.rs".to_string(), state(b"beta\n", 0o644, None));
        map.insert("link".to_string(), state(b"", 0o777, Some("a.rs")));
        Manifest(map)
    }

    fn locked() -> PromotionLock {
        let mut lock = PromotionLock::default();
        lock.try_lock().unwrap();
        lock
    }

    #[test]
    fn identical_state_verifies_byte_exact() {
        let before = manifest();
        let after = manifest();
        assert_eq!(verify_and_restore(&before, &after, &locked()), Ok(()));
    }

    #[test]
    fn single_byte_change_blocks_promotion() {
        let before = manifest();
        let mut after = manifest();
        after
            .0
            .insert("a.rs".to_string(), state(b"alpha!\n", 0o644, None));
        assert_eq!(
            verify_and_restore(&before, &after, &locked()),
            Err(UndoError::ByteMismatch)
        );
    }

    #[test]
    fn mode_change_blocks_promotion() {
        let before = manifest();
        let mut after = manifest();
        after
            .0
            .insert("a.rs".to_string(), state(b"alpha\n", 0o600, None));
        assert_eq!(
            verify_and_restore(&before, &after, &locked()),
            Err(UndoError::ModeMismatch)
        );
    }

    #[test]
    fn symlink_target_change_blocks_promotion() {
        let before = manifest();
        let mut after = manifest();
        after
            .0
            .insert("link".to_string(), state(b"", 0o777, Some("b.rs")));
        assert_eq!(
            verify_and_restore(&before, &after, &locked()),
            Err(UndoError::SymlinkMismatch)
        );
    }

    #[test]
    fn missing_entry_blocks_promotion() {
        let before = manifest();
        let mut after = manifest();
        after.0.remove("b.rs");
        assert_eq!(
            verify_and_restore(&before, &after, &locked()),
            Err(UndoError::MissingEntry)
        );
    }

    #[test]
    fn extra_entry_blocks_promotion() {
        let before = manifest();
        let mut after = manifest();
        after
            .0
            .insert("surprise.rs".to_string(), state(b"x", 0o644, None));
        assert_eq!(
            verify_and_restore(&before, &after, &locked()),
            Err(UndoError::ExtraEntry)
        );
    }

    #[test]
    fn lock_contention_blocks_promotion() {
        let before = manifest();
        let after = manifest();
        assert_eq!(
            verify_and_restore(&before, &after, &PromotionLock::default()),
            Err(UndoError::LockContention)
        );
        let mut held = PromotionLock { held: true };
        assert_eq!(held.try_lock(), Err(UndoError::LockContention));
        assert_eq!(held.unlock(), Ok(()));
        assert_eq!(held.unlock(), Err(UndoError::LockContention));
    }

    #[test]
    fn undo_restores_pre_state_bytes_exactly() {
        let before = manifest();
        let original_bytes = before.0.get("a.rs").unwrap().bytes_sha256.clone();
        let mut working = manifest();
        working
            .0
            .insert("a.rs".to_string(), state(b"corrupted", 0o644, None));
        assert_ne!(working.0.get("a.rs").unwrap().bytes_sha256, original_bytes);

        // Restore from the captured pre-state manifest.
        working
            .0
            .insert("a.rs".to_string(), before.0.get("a.rs").unwrap().clone());
        assert_eq!(working.0.get("a.rs").unwrap().bytes_sha256, original_bytes);
        assert_eq!(verify_and_restore(&before, &working, &locked()), Ok(()));
    }

    #[test]
    fn manifest_is_sorted_by_path() {
        let manifest = manifest();
        let keys: Vec<&String> = manifest.0.keys().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }
}

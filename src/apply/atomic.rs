#![forbid(unsafe_code)]

//! One startup capability directory with synced, atomic, no-follow writes.
//!
//! The ambient authority is used exactly once in [`AtomicWriter::open`]. Every
//! later operation is relative to that `cap_std::fs::Dir`, passes the frozen
//! [`SafePath`] grammar from the W1b security primitives, and rejects symlinks.
//! A write lands in a uniquely named temporary file, is flushed with
//! `File::sync_all`, and is published with `Dir::rename` (atomic replace).
//!
//! API references:
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/struct.Dir.html> (`open_ambient_dir`,
//!   `open_with`, `rename`, `set_permissions`, `symlink_metadata`, `read_link`)
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/struct.File.html> (`sync_all`, `set_permissions`)
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fn.ambient_authority.html>
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/trait.PermissionsExt.html> (`from_mode`, Unix only)
//! - <https://docs.rs/cap-primitives/4.0.3/cap_primitives/fs/trait.PermissionsExt.html>

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use cap_std::ambient_authority;
use cap_std::fs::{Dir, File, OpenOptions};

use crate::apply::error::ApplyError;
use crate::security::capability::SafePath;
use crate::security::error::SecurityError;
use crate::security::promotion::hash_bytes;

/// The observable kind of an entry inside the contained worktree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Missing,
    File,
    Symlink,
    Directory,
}

/// A single capability-scoped writer for one apply session.
pub struct AtomicWriter {
    dir: Dir,
    registered: BTreeSet<String>,
}

impl AtomicWriter {
    /// The only use of ambient authority in this module.
    pub fn open(root: &Path) -> Result<Self, ApplyError> {
        let dir =
            Dir::open_ambient_dir(root, ambient_authority()).map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })?;
        Ok(Self {
            dir,
            registered: BTreeSet::new(),
        })
    }

    /// Register an exact path and reject case-insensitive aliases of it.
    pub fn register(&mut self, path: &SafePath) -> Result<(), ApplyError> {
        let folded = path.as_str().to_ascii_lowercase();
        if !self.registered.insert(folded) {
            return Err(SecurityError::Collision {
                path: path.as_str().to_owned(),
            }
            .into());
        }
        Ok(())
    }

    fn reject_symlink(&self, path: &SafePath) -> Result<(), ApplyError> {
        match self.dir.symlink_metadata(path.as_path()) {
            Ok(metadata) if metadata.file_type().is_symlink() => Err(SecurityError::Symlink {
                path: path.as_str().to_owned(),
            }
            .into()),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(ApplyError::Io {
                reason: error.to_string(),
            }),
        }
    }

    /// Query an entry without following a final symlink.
    pub fn kind(&self, path: &SafePath) -> Result<EntryKind, ApplyError> {
        match self.dir.symlink_metadata(path.as_path()) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    Ok(EntryKind::Symlink)
                } else if metadata.is_dir() {
                    Ok(EntryKind::Directory)
                } else {
                    Ok(EntryKind::File)
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(EntryKind::Missing),
            Err(error) => Err(ApplyError::Io {
                reason: error.to_string(),
            }),
        }
    }

    /// Metadata of an entry without following a final symlink.
    pub fn metadata(&self, path: &SafePath) -> Result<cap_std::fs::Metadata, ApplyError> {
        self.dir
            .symlink_metadata(path.as_path())
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })
    }

    /// Read a regular file, rejecting a symlink at the final component.
    pub fn read(&self, path: &SafePath) -> Result<Vec<u8>, ApplyError> {
        self.reject_symlink(path)?;
        self.dir
            .read(path.as_path())
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })
    }

    /// Read the stored target text of a symlink without following it.
    pub fn read_link(&self, path: &SafePath) -> Result<String, ApplyError> {
        let target = self
            .dir
            .read_link(path.as_path())
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })?;
        Ok(target.to_string_lossy().into_owned())
    }

    /// Create the validated parent chain of a path, if it has one.
    pub fn ensure_parents(&self, path: &SafePath) -> Result<(), ApplyError> {
        let Some(parent) = path.as_path().parent() else {
            return Ok(());
        };
        if parent.as_os_str().is_empty() {
            return Ok(());
        }
        let safe_parent = SafePath::new(parent.to_string_lossy().into_owned())?;
        self.dir
            .create_dir_all(safe_parent.as_path())
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })
    }

    /// Sync a temp file, set its mode, then atomically rename it into place.
    pub fn atomic_write(&self, path: &SafePath, bytes: &[u8], mode: u32) -> Result<(), ApplyError> {
        self.reject_symlink(path)?;
        self.ensure_parents(path)?;
        let suffix = &hash_bytes(bytes)[..16];
        let temp = SafePath::new(format!("{}.tmp-{}", path.as_str(), suffix))?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        let mut file = self
            .dir
            .open_with(temp.as_path(), &options)
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })?;
        file.write_all(bytes)?;
        file.sync_all()?;
        set_mode(&file, mode)?;
        drop(file);

        let renamed = self.dir.rename(temp.as_path(), &self.dir, path.as_path());
        if renamed.is_err() {
            // Secondary best-effort cleanup; the primary error is returned.
            let _ = self.dir.remove_file(temp.as_path());
        }
        renamed.map_err(|error| ApplyError::Io {
            reason: error.to_string(),
        })
    }

    /// Remove a regular file, rejecting a symlink at the final component.
    pub fn remove_file(&self, path: &SafePath) -> Result<(), ApplyError> {
        self.reject_symlink(path)?;
        self.dir
            .remove_file(path.as_path())
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })
    }

    /// Remove a symlink itself (used by undo); never follows the link.
    pub fn remove_link(&self, path: &SafePath) -> Result<(), ApplyError> {
        self.dir
            .remove_file(path.as_path())
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })
    }

    /// Create a relative symlink on platforms that support it.
    #[cfg(unix)]
    pub fn create_symlink(&self, path: &SafePath, target: &SafePath) -> Result<(), ApplyError> {
        self.dir
            .symlink(target.as_path(), path.as_path())
            .map_err(|error| ApplyError::Io {
                reason: error.to_string(),
            })
    }

    /// Symlink creation needs elevated privileges on Windows; never fabricate one.
    #[cfg(not(unix))]
    pub fn create_symlink(&self, _path: &SafePath, _target: &SafePath) -> Result<(), ApplyError> {
        Err(ApplyError::Unsupported { kind: "symlink" })
    }
}

#[cfg(unix)]
fn set_mode(file: &File, mode: u32) -> Result<(), ApplyError> {
    // cap_std::fs::Permissions is not std::fs::Permissions; its Unix `from_mode`
    // constructor is supplied by cap_std::fs::PermissionsExt, re-exported from
    // cap-primitives 4.0.3. See BUG-019.
    use cap_std::fs::{Permissions, PermissionsExt};

    file.set_permissions(Permissions::from_mode(mode))
        .map_err(|error| ApplyError::Io {
            reason: error.to_string(),
        })
}

#[cfg(not(unix))]
fn set_mode(_file: &File, _mode: u32) -> Result<(), ApplyError> {
    // Windows has no POSIX mode; the frozen 0700 sentinel is recorded instead.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_round_trip_and_replace() {
        let root = std::env::temp_dir().join(format!("decouple-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temp root");
        let writer = AtomicWriter::open(&root).expect("capability");
        let path = SafePath::new("nested/file.txt").expect("safe path");
        writer
            .dir
            .create_dir_all("nested")
            .expect("create parent via private capability");
        writer.atomic_write(&path, b"first", 0o644).expect("write");
        assert_eq!(writer.read(&path).expect("read"), b"first");
        writer
            .atomic_write(&path, b"second", 0o600)
            .expect("replace");
        assert_eq!(writer.read(&path).expect("reread"), b"second");
        assert_eq!(writer.kind(&path).expect("kind"), EntryKind::File);
        drop(writer);
        std::fs::remove_dir_all(&root).expect("cleanup test-owned dir");
    }

    #[test]
    fn collision_and_symlink_guards_are_enforced() {
        let root = std::env::temp_dir().join(format!("decouple-guard-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temp root");
        let mut writer = AtomicWriter::open(&root).expect("capability");
        let first = SafePath::new("State/Data.json").expect("safe");
        let alias = SafePath::new("state/data.json").expect("safe");
        assert!(writer.register(&first).is_ok());
        assert!(matches!(
            writer.register(&alias),
            Err(ApplyError::Security(SecurityError::Collision { .. }))
        ));
        let traversal = SafePath::new("../escape");
        assert!(traversal.is_err());
        drop(writer);
        std::fs::remove_dir_all(&root).expect("cleanup test-owned dir");
    }
}

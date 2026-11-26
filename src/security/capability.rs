#![forbid(unsafe_code)]

//! One startup `cap_std::fs::Dir`, with all later I/O relative to it.
//!
//! The ambient authority is used exactly once, in [`WorktreeDir::open`]. No
//! ambient path API is reachable from untrusted input afterwards.

use std::collections::BTreeSet;
use std::path::Path;

use cap_fs_ext::DirExt;
use cap_std::ambient_authority;
use cap_std::fs::Dir;

use crate::security::error::SecurityError;

const MAX_RELATIVE_PATH_BYTES: usize = 4096;

/// A path that has passed the full closed containment grammar.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafePath(String);

impl SafePath {
    pub fn new(value: impl Into<String>) -> Result<Self, SecurityError> {
        let value = value.into();
        validate_relative(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }
}

/// Reject every escape form named by the frozen security policy.
pub fn validate_relative(value: &str) -> Result<(), SecurityError> {
    let reject = |reason: &str| SecurityError::InvalidPath {
        reason: reason.to_owned(),
    };
    if value.is_empty() {
        return Err(reject("empty"));
    }
    if value.len() > MAX_RELATIVE_PATH_BYTES {
        return Err(reject("too-long"));
    }
    if value.starts_with('/') || value.starts_with('\\') {
        return Err(reject("absolute"));
    }
    // Backslash and colonogether reject UNC prefixes (`\\?\`, `\\.\`),
    // drive prefixes and NTFS alternate data streams.
    if value.contains('\\') || value.contains(':') {
        return Err(reject("separator-or-stream"));
    }
    if value.chars().any(|c| (c as u32) < 0x20 || c == '\u{007f}') {
        return Err(reject("control-character"));
    }
    for segment in value.split('/') {
        if segment.is_empty() || segment == "." {
            return Err(reject("non-normalized"));
        }
        if segment == ".." {
            return Err(reject("parent-directory"));
        }
        if segment.ends_with(' ') || segment.ends_with('.') {
            return Err(reject("trailing-space-or-period"));
        }
        if is_reserved_device(segment) {
            return Err(reject("reserved-device"));
        }
    }
    Ok(())
}

fn is_reserved_device(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    if let Some(number) = base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
    {
        return matches!(number, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9");
    }
    false
}

/// The single capability root. Constructed once at startup.
pub struct WorktreeDir {
    dir: Dir,
    collisions: BTreeSet<String>,
}

impl WorktreeDir {
    /// The only use of ambient authority in this module.
    pub fn open(root: &Path) -> Result<Self, SecurityError> {
        let dir = Dir::open_ambient_dir(root, ambient_authority()).map_err(|error| {
            SecurityError::Io {
                reason: error.to_string(),
            }
        })?;
        Ok(Self {
            dir,
            collisions: BTreeSet::new(),
        })
    }

    /// Register an exact path and reject case-insensitive aliases of it.
    pub fn register(&mut self, path: &SafePath) -> Result<(), SecurityError> {
        let folded = path.as_str().to_ascii_lowercase();
        if !self.collisions.insert(folded) {
            return Err(SecurityError::Collision {
                path: path.as_str().to_owned(),
            });
        }
        Ok(())
    }

    fn reject_symlink(&self, path: &SafePath) -> Result<(), SecurityError> {
        match self.dir.symlink_metadata(path.as_path()) {
            Ok(metadata) if metadata.file_type().is_symlink() => Err(SecurityError::Symlink {
                path: path.as_str().to_owned(),
            }),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(SecurityError::Io {
                reason: error.to_string(),
            }),
        }
    }

    pub fn read(&self, path: &SafePath) -> Result<Vec<u8>, SecurityError> {
        self.reject_symlink(path)?;
        self.dir
            .read(path.as_path())
            .map_err(|error| SecurityError::Io {
                reason: error.to_string(),
            })
    }

    pub fn write(&self, path: &SafePath, bytes: &[u8]) -> Result<(), SecurityError> {
        self.reject_symlink(path)?;
        self.dir
            .write(path.as_path(), bytes)
            .map_err(|error| SecurityError::Io {
                reason: error.to_string(),
            })
    }

    pub fn create_dir(&self, path: &SafePath) -> Result<(), SecurityError> {
        self.dir
            .create_dir(path.as_path())
            .map_err(|error| SecurityError::Io {
                reason: error.to_string(),
            })
    }

    /// `canonicalize` in cap-std returns a path relative to the capability.
    pub fn canonicalize(&self, path: &SafePath) -> Result<SafePath, SecurityError> {
        let resolved =
            self.dir
                .canonicalize(path.as_path())
                .map_err(|error| SecurityError::Io {
                    reason: error.to_string(),
                })?;
        let text = resolved.to_string_lossy().into_owned();
        SafePath::new(text)
    }

    /// Open a directory only when the final component is not a symlink.
    pub fn open_dir_nofollow(&self, path: &SafePath) -> Result<Dir, SecurityError> {
        self.dir
            .open_dir_nofollow(path.as_path())
            .map_err(|error| SecurityError::Io {
                reason: error.to_string(),
            })
    }

    pub fn symlink_metadata(
        &self,
        path: &SafePath,
    ) -> Result<cap_std::fs::Metadata, SecurityError> {
        self.dir
            .symlink_metadata(path.as_path())
            .map_err(|error| SecurityError::Io {
                reason: error.to_string(),
            })
    }

    pub fn remove_file(&self, path: &SafePath) -> Result<(), SecurityError> {
        self.reject_symlink(path)?;
        self.dir
            .remove_file(path.as_path())
            .map_err(|error| SecurityError::Io {
                reason: error.to_string(),
            })
    }

    pub fn rename(&self, from: &SafePath, to: &SafePath) -> Result<(), SecurityError> {
        self.reject_symlink(from)?;
        self.reject_symlink(to)?;
        self.dir
            .rename(from.as_path(), &self.dir, to.as_path())
            .map_err(|error| SecurityError::Io {
                reason: error.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_absolute() {
        assert!(validate_relative("src/lib.rs").is_ok());
        assert_eq!(
            validate_relative("a/../b"),
            Err(SecurityError::InvalidPath {
                reason: "parent-directory".to_owned()
            })
        );
        assert!(validate_relative("/etc/passwd").is_err());
        assert!(validate_relative("a\\b").is_err());
    }

    #[test]
    fn rejects_unc_ads_devices_and_trailing_characters() {
        assert!(validate_relative("\\\\?\\C:\\secret").is_err());
        assert!(validate_relative("\\\\.\\pipe\\x").is_err());
        assert!(validate_relative("file.txt:stream").is_err());
        assert!(validate_relative("CON.txt").is_err());
        assert!(validate_relative("lpt9").is_err());
        assert!(validate_relative("name.").is_err());
        assert!(validate_relative("name ").is_err());
        assert!(validate_relative("bad\nname").is_err());
    }

    #[test]
    fn case_insensitive_collision_is_rejected() {
        let mut dir = WorktreeDir::open(Path::new(".")).expect("open capability");
        let first = SafePath::new("State/Data.json").expect("valid path");
        let alias = SafePath::new("state/data.json").expect("valid path");
        assert!(dir.register(&first).is_ok());
        assert!(matches!(
            dir.register(&alias),
            Err(SecurityError::Collision { .. })
        ));
    }
}

#![forbid(unsafe_code)]

//! File, mode and symlink pre-state capture, verification and byte-exact restore.
//!
//! The W1b `PreStateManifest`, `FileEntry` and `UndoCheck` types are reused
//! unchanged; this module adds the stored bytes and symlink targets needed to
//! restore a contained worktree byte-for-byte.
//!
//! API references:
//! - <https://docs.rs/cap-std/4.0.3/cap_std/fs/struct.Metadata.html>
//! - <https://docs.rs/sha2/0.11.2/sha2/> (`Sha256`, `Digest`)

use std::collections::{BTreeMap, BTreeSet};

use crate::apply::atomic::{AtomicWriter, EntryKind};
use crate::apply::error::ApplyError;
use crate::model::{
    ContentId, FileManifest, ManifestEntry, ManifestKind, content_id_of, content_id_without_self,
};
use crate::security::capability::SafePath;
use crate::security::promotion::{FileEntry, PreStateManifest, UndoCheck, hash_bytes};

/// Complete pre-state needed to prove and perform a byte-exact undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreState {
    /// W1b manifest of SHA-256, POSIX mode and symlink flag for every watched path.
    pub entries: PreStateManifest,
    /// Stored bytes of regular files, keyed by relative path.
    pub file_bytes: BTreeMap<String, Vec<u8>>,
    /// Stored link targets, keyed by relative path.
    pub symlink_targets: BTreeMap<String, String>,
    /// Watched paths that did not exist before apply and must be removed on undo.
    pub absent_paths: Vec<String>,
    /// Content-addressed public manifest for receipts and audits.
    pub model: FileManifest,
}

impl PreState {
    /// Content ID of the public manifest, excluding its own `contentId`.
    pub fn manifest_content_id(&self) -> Result<ContentId, ApplyError> {
        Ok(self.model.compute_content_id()?)
    }
}

#[cfg(unix)]
fn mode_of(metadata: &cap_std::fs::Metadata) -> u32 {
    use cap_std::fs::MetadataExt;

    metadata.mode() & 0o777
}

#[cfg(not(unix))]
fn mode_of(_metadata: &cap_std::fs::Metadata) -> u32 {
    // Windows exposes no POSIX mode; record the frozen 0700 sentinel.
    0o700
}

fn target_content_id(target: &str) -> Result<ContentId, ApplyError> {
    let value = serde_json::json!({ "symlinkTarget": target });
    Ok(content_id_of(&value)?)
}

/// Capture the pre-state of every watched path through the one capability.
pub fn capture_pre_state(
    writer: &mut AtomicWriter,
    watched: &[String],
) -> Result<PreState, ApplyError> {
    let mut manifest = PreStateManifest::new();
    let mut file_bytes = BTreeMap::new();
    let mut symlink_targets = BTreeMap::new();
    let mut absent_paths = Vec::new();
    let mut model_entries = BTreeMap::new();

    for path in watched {
        let safe = SafePath::new(path.clone())?;
        writer.register(&safe)?;
        match writer.kind(&safe)? {
            EntryKind::Missing => {
                absent_paths.push(path.clone());
            }
            EntryKind::File => {
                let bytes = writer.read(&safe)?;
                let digest = hash_bytes(&bytes);
                let metadata = writer.metadata(&safe)?;
                let mode = mode_of(&metadata);
                manifest.insert(
                    path.clone(),
                    FileEntry {
                        sha256: digest.clone(),
                        mode,
                        is_symlink: false,
                    },
                );
                file_bytes.insert(path.clone(), bytes.clone());
                model_entries.insert(
                    path.clone(),
                    ManifestEntry {
                        kind: ManifestKind::File,
                        content_id: ContentId::new(format!("sha256:{digest}"))?,
                        mode: format!("{mode:03o}"),
                        bytes: bytes.len() as u64,
                        target: None,
                        redaction_codes: Vec::new(),
                    },
                );
            }
            EntryKind::Symlink => {
                let target = writer.read_link(&safe)?;
                let metadata = writer.metadata(&safe)?;
                let mode = mode_of(&metadata);
                let content_id = target_content_id(&target)?;
                manifest.insert(
                    path.clone(),
                    FileEntry {
                        sha256: content_id.as_str().to_owned(),
                        mode,
                        is_symlink: true,
                    },
                );
                symlink_targets.insert(path.clone(), target.clone());
                model_entries.insert(
                    path.clone(),
                    ManifestEntry {
                        kind: ManifestKind::Symlink,
                        content_id,
                        mode: format!("{mode:03o}"),
                        bytes: 0,
                        target: Some(target),
                        redaction_codes: Vec::new(),
                    },
                );
            }
            EntryKind::Directory => {
                return Err(ApplyError::Unsupported {
                    kind: "directory-in-watched-set",
                });
            }
        }
    }

    let mut model = FileManifest {
        contract_version: crate::contracts::status::CONTRACT_VERSION.to_owned(),
        content_id: ContentId::new(format!("sha256:{}", "0".repeat(64)))?,
        entries: model_entries,
    };
    if !model.entries.is_empty() {
        model.validate()?;
    }
    model.content_id = content_id_without_self(&model)?;

    Ok(PreState {
        entries: manifest,
        file_bytes,
        symlink_targets,
        absent_paths,
        model,
    })
}

/// Compare every recorded byte, mode, symlink target and prior absence.
pub fn verify_pre_state(writer: &AtomicWriter, pre: &PreState) -> Result<UndoCheck, ApplyError> {
    let mut mismatches = Vec::new();
    for (path, expected) in &pre.entries.entries {
        let safe = SafePath::new(path.clone())?;
        let actual_kind = writer.kind(&safe)?;
        if expected.is_symlink {
            if actual_kind != EntryKind::Symlink {
                mismatches.push(format!("symlink:{path}"));
                continue;
            }
            let target = writer.read_link(&safe)?;
            if pre.symlink_targets.get(path) != Some(&target) {
                mismatches.push(format!("target:{path}"));
            }
            continue;
        }
        if actual_kind == EntryKind::Symlink {
            mismatches.push(format!("symlink:{path}"));
            continue;
        }
        if actual_kind != EntryKind::File {
            mismatches.push(format!("missing:{path}"));
            continue;
        }
        let mode = mode_of(&writer.metadata(&safe)?);
        if mode != expected.mode {
            mismatches.push(format!("mode:{path}"));
        }
        let bytes = writer.read(&safe)?;
        if hash_bytes(&bytes) != expected.sha256 {
            mismatches.push(format!("content:{path}"));
        }
    }
    for path in &pre.absent_paths {
        let safe = SafePath::new(path.clone())?;
        if writer.kind(&safe)? != EntryKind::Missing {
            mismatches.push(format!("unexpected:{path}"));
        }
    }
    Ok(UndoCheck {
        ok: mismatches.is_empty(),
        mismatches,
    })
}

/// Restore every watched path and remove paths that were absent before apply.
pub fn restore_pre_state(writer: &AtomicWriter, pre: &PreState) -> Result<Vec<String>, ApplyError> {
    let mut restored = BTreeSet::new();
    for path in &pre.absent_paths {
        let safe = SafePath::new(path.clone())?;
        match writer.kind(&safe)? {
            EntryKind::Missing => {}
            EntryKind::Symlink => writer.remove_link(&safe)?,
            _ => writer.remove_file(&safe)?,
        }
        restored.insert(path.clone());
    }
    for (path, entry) in &pre.entries.entries {
        let safe = SafePath::new(path.clone())?;
        if entry.is_symlink {
            let target_text = pre
                .symlink_targets
                .get(path)
                .ok_or(ApplyError::ManifestMismatch { path: path.clone() })?;
            let target = SafePath::new(target_text.clone())?;
            match writer.kind(&safe)? {
                EntryKind::Missing => {}
                EntryKind::Symlink => writer.remove_link(&safe)?,
                _ => writer.remove_file(&safe)?,
            }
            writer.create_symlink(&safe, &target)?;
        } else {
            let bytes = pre
                .file_bytes
                .get(path)
                .ok_or(ApplyError::ManifestMismatch { path: path.clone() })?;
            writer.atomic_write(&safe, bytes, entry.mode)?;
        }
        restored.insert(path.clone());
    }
    Ok(restored.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_verify_and_restore_are_byte_exact() {
        let root = std::env::temp_dir().join(format!("decouple-manifest-{}", std::process::id()));
        std::fs::create_dir_all(root.join("src")).expect("temp root");
        std::fs::write(root.join("src/a.txt"), b"original").expect("seed file");
        let mut writer = AtomicWriter::open(&root).expect("capability");
        let watched = vec!["src/a.txt".to_owned(), "src/absent.txt".to_owned()];
        let pre = capture_pre_state(&mut writer, &watched).expect("capture");
        assert_eq!(pre.file_bytes["src/a.txt"], b"original");
        assert_eq!(pre.absent_paths, vec!["src/absent.txt".to_owned()]);
        assert!(verify_pre_state(&writer, &pre).expect("verify").ok);

        let changed = SafePath::new("src/a.txt").expect("safe");
        writer
            .atomic_write(&changed, b"modified", 0o644)
            .expect("modify");
        let created = SafePath::new("src/absent.txt").expect("safe");
        writer
            .atomic_write(&created, b"new", 0o644)
            .expect("create");
        assert!(!verify_pre_state(&writer, &pre).expect("verify dirty").ok);

        let restored = restore_pre_state(&writer, &pre).expect("restore");
        assert_eq!(restored, watched);
        let check = verify_pre_state(&writer, &pre).expect("verify clean");
        assert!(check.ok, "{}", check.mismatches.join(","));
        assert!(
            pre.manifest_content_id()
                .expect("id")
                .as_str()
                .starts_with("sha256:")
        );
        drop(writer);
        std::fs::remove_dir_all(&root).expect("cleanup test-owned dir");
    }
}

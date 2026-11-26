#![forbid(unsafe_code)]

//! One apply session: global lock, contained writer, pre-state and receipts.
//!
//! Promotion and undo both require the single non-blocking global promotion
//! lock. Quarantine preserves bytes; it never force-removes a worktree.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::apply::atomic::AtomicWriter;
use crate::apply::error::ApplyError;
use crate::apply::manifest::{PreState, capture_pre_state, restore_pre_state, verify_pre_state};
use crate::apply::receipt::{ApplyReceipt, ApplyReceiptParts, QuarantineRecord, UndoReceipt};
use crate::model::SeamPlan;
use crate::security::SecurityError;
use crate::security::promotion::{GlobalPromotionLock, PromotionGuard, hash_bytes, promote};
use crate::transform::{build_stage_plan, expired_bridges};

/// All inputs needed to apply exactly one step.
pub struct ApplyRequest<'a> {
    pub plan: &'a SeamPlan,
    pub step_id: &'a str,
    /// Content-ID-keyed bytes; each entry is hash-checked before it is written.
    pub contents: &'a BTreeMap<String, Vec<u8>>,
    /// Symbols still present after the step; must include every frozen API symbol.
    pub observed_api: &'a [String],
}

/// A locked, contained apply session over one worktree.
pub struct ApplySession<'a> {
    _lock: PromotionGuard<'a>,
    writer: AtomicWriter,
    pre_state: PreState,
    applied: BTreeSet<String>,
    quarantined: Option<QuarantineRecord>,
}

/// Begin a session: acquire the global lock first, then capture pre-state.
pub fn build_apply_session<'a>(
    root: &Path,
    lock: &'a GlobalPromotionLock,
    watched: &[String],
) -> Result<ApplySession<'a>, ApplyError> {
    let guard = lock.try_lock().map_err(|error| match error {
        SecurityError::LockContention => ApplyError::LockContention,
        other => ApplyError::Security(other),
    })?;
    let mut writer = AtomicWriter::open(root)?;
    let pre_state = capture_pre_state(&mut writer, watched)?;
    Ok(ApplySession {
        _lock: guard,
        writer,
        pre_state,
        applied: BTreeSet::new(),
        quarantined: None,
    })
}

impl<'a> ApplySession<'a> {
    /// Apply one staged step and return its content-addressed receipt.
    pub fn apply_step(&mut self, request: ApplyRequest<'_>) -> Result<ApplyReceipt, ApplyError> {
        if let Some(record) = &self.quarantined {
            return Err(ApplyError::Quarantined {
                id: record.id.clone(),
            });
        }
        let staged = build_stage_plan(request.plan)?;
        let step = staged
            .find(request.step_id)
            .ok_or(ApplyError::InvalidPlan { field: "stepId" })?;

        for symbol in &step.frozen_api {
            if !request.observed_api.iter().any(|value| value == symbol) {
                return Err(ApplyError::FrozenApiViolation {
                    symbol: symbol.clone(),
                });
            }
        }

        let mut writes_applied = Vec::new();
        let mut deletes_applied = Vec::new();
        let mut symlinks_applied = Vec::new();
        let mut bridges_installed = Vec::new();
        let mut bridges_expired = Vec::new();

        for bridge in expired_bridges(&staged, step.index) {
            let path = crate::security::capability::SafePath::new(bridge.path.clone())?;
            match self.writer.kind(&path)? {
                crate::apply::atomic::EntryKind::Missing => {}
                crate::apply::atomic::EntryKind::Symlink => self.writer.remove_link(&path)?,
                _ => self.writer.remove_file(&path)?,
            }
            bridges_expired.push(bridge.path.clone());
            self.applied.insert(bridge.path.clone());
        }

        for write in &step.change_set.writes {
            let bytes = request
                .contents
                .get(write.content_id.as_str())
                .ok_or_else(|| ApplyError::ContentMismatch {
                    path: write.path.clone(),
                })?;
            if format!("sha256:{}", hash_bytes(bytes)) != write.content_id.as_str() {
                return Err(ApplyError::ContentMismatch {
                    path: write.path.clone(),
                });
            }
            let mode =
                u32::from_str_radix(&write.mode, 8).map_err(|_| ApplyError::InvalidPlan {
                    field: "write mode",
                })?;
            let path = crate::security::capability::SafePath::new(write.path.clone())?;
            self.writer.atomic_write(&path, bytes, mode)?;
            writes_applied.push(write.path.clone());
            self.applied.insert(write.path.clone());
        }

        for delete in &step.change_set.deletes {
            let path = crate::security::capability::SafePath::new(delete.clone())?;
            if self.writer.kind(&path)? != crate::apply::atomic::EntryKind::Missing {
                self.writer.remove_file(&path)?;
            }
            deletes_applied.push(delete.clone());
            self.applied.insert(delete.clone());
        }

        for link in &step.change_set.symlinks {
            let path = crate::security::capability::SafePath::new(link.path.clone())?;
            let target = crate::security::capability::SafePath::new(link.target.clone())?;
            self.writer.create_symlink(&path, &target)?;
            symlinks_applied.push(link.path.clone());
            self.applied.insert(link.path.clone());
        }

        for bridge in &step.change_set.bridges {
            let path = crate::security::capability::SafePath::new(bridge.path.clone())?;
            let bytes = crate::apply::bridge_shim_bytes(bridge)?;
            self.writer.atomic_write(&path, &bytes, 0o644)?;
            bridges_installed.push(bridge.path.clone());
            self.applied.insert(bridge.path.clone());
        }

        ApplyReceipt::new(ApplyReceiptParts {
            plan_content_id: staged.plan_content_id.clone(),
            step_id: step.step_id.clone(),
            step_index: step.index,
            writes_applied,
            deletes_applied,
            symlinks_applied,
            bridges_installed,
            bridges_expired,
            pre_state_manifest_content_id: self.pre_state.manifest_content_id()?,
            frozen_api_verified: true,
        })
    }

    /// Restore pre-state byte-for-byte and return the verification receipt.
    pub fn undo_step(&mut self, step_id: &str) -> Result<UndoReceipt, ApplyError> {
        if let Some(record) = &self.quarantined {
            return Err(ApplyError::Quarantined {
                id: record.id.clone(),
            });
        }
        let restored = restore_pre_state(&self.writer, &self.pre_state)?;
        let check = verify_pre_state(&self.writer, &self.pre_state)?;
        let removed: Vec<String> = self
            .applied
            .iter()
            .filter(|path| self.pre_state.absent_paths.contains(path))
            .cloned()
            .collect();
        UndoReceipt::new(step_id.to_owned(), restored, removed, check.mismatches)
    }

    /// Promote only with the lock held and a clean byte-exact undo check.
    pub fn promote_locked(&self, receipt: &UndoReceipt) -> Result<(), ApplyError> {
        receipt.validate()?;
        if !receipt.ok {
            return Err(ApplyError::Undo {
                reason: receipt.mismatches.join(","),
            });
        }
        let check = verify_pre_state(&self.writer, &self.pre_state)?;
        if !check.ok {
            return Err(ApplyError::Undo {
                reason: check.mismatches.join(","),
            });
        }
        promote(&self._lock, &check)?;
        Ok(())
    }

    /// Preserve the worktree and record it as quarantined; never force-remove it.
    pub fn quarantine_worktree(
        &mut self,
        step_id: &str,
        reason: &str,
    ) -> Result<QuarantineRecord, ApplyError> {
        let id = format!("q-{step_id}-{}", self.applied.len());
        let preserved: Vec<String> = self.applied.iter().cloned().collect();
        let record = QuarantineRecord::new(id, step_id.to_owned(), reason.to_owned(), preserved)?;
        self.quarantined = Some(record.clone());
        Ok(record)
    }

    pub fn is_quarantined(&self) -> bool {
        self.quarantined.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Bridge, ChangeSet, ContentId, FileWrite, Rollback, StepContract, Verification,
        content_id_without_self,
    };

    fn id(seed: char) -> ContentId {
        ContentId::new(format!("sha256:{}", seed.to_string().repeat(64))).expect("id")
    }

    /// A valid one-step plan whose write content ID matches real bytes.
    fn test_plan(bytes: &[u8]) -> (SeamPlan, String) {
        let write_id = format!("sha256:{}", hash_bytes(bytes));
        let mut changes = ChangeSet {
            content_id: id('0'),
            writes: vec![FileWrite {
                path: "src/app.ts".to_owned(),
                content_id: ContentId::new(write_id.clone()).expect("id"),
                mode: "644".to_owned(),
            }],
            deletes: Vec::new(),
            symlinks: Vec::new(),
            bridges: vec![Bridge {
                path: "bridges/extract-app-run.ts".to_owned(),
                target: "src/app.ts".to_owned(),
                content_id: id('5'),
                expires_at_step: 1,
            }],
        };
        changes.content_id = changes.compute_content_id().expect("change id");
        let step = StepContract {
            step_id: "extract-app-run".to_owned(),
            index: 0,
            title: "Apply one".to_owned(),
            rationale: "deterministic test step".to_owned(),
            seam_score: 0.5,
            frozen_api: vec!["run".to_owned()],
            input_node_ids: Vec::new(),
            change_set: changes,
            verification: Verification {
                parity_precheck: true,
                parity_postcheck: true,
                perf_compare: true,
                commands: Vec::new(),
            },
            rollback: Rollback {
                pre_state_manifest_content_id: id('7'),
                byte_exact: true,
                global_promotion_lock: true,
            },
        };
        let mut plan = SeamPlan {
            contract_version: crate::contracts::status::CONTRACT_VERSION.to_owned(),
            content_id: id('0'),
            graph_content_id: id('1'),
            previous_content_id: None,
            steps: vec![step],
        };
        plan.content_id = content_id_without_self(&plan).expect("plan id");
        (plan, write_id)
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("decouple-session-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("src")).expect("root");
        std::fs::write(root.join("src/app.ts"), b"original").expect("seed");
        root
    }

    #[test]
    fn apply_undo_promote_is_byte_exact() {
        let root = temp_root("cycle");
        let (plan, write_id) = test_plan(b"rewritten");
        let watched = crate::plan::collect_watched_paths(&plan);
        let lock = GlobalPromotionLock::new();
        let mut session = build_apply_session(&root, &lock, &watched).expect("session");

        let mut contents = BTreeMap::new();
        contents.insert(write_id, b"rewritten".to_vec());
        let observed = plan.steps[0].frozen_api.clone();
        let receipt = session
            .apply_step(ApplyRequest {
                plan: &plan,
                step_id: "extract-app-run",
                contents: &contents,
                observed_api: &observed,
            })
            .expect("apply");
        assert!(receipt.validate().is_ok());
        assert_eq!(receipt.bridges_installed.len(), 1);
        assert_eq!(
            std::fs::read(root.join("src/app.ts")).expect("read"),
            b"rewritten"
        );
        assert!(root.join("bridges/extract-app-run.ts").exists());

        let undo = session.undo_step("extract-app-run").expect("undo");
        assert!(undo.ok);
        assert!(undo.validate().is_ok());
        session.promote_locked(&undo).expect("promote");
        assert_eq!(
            std::fs::read(root.join("src/app.ts")).expect("reread"),
            b"original"
        );
        assert!(!root.join("bridges/extract-app-run.ts").exists());
        drop(session);
        std::fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn contention_and_frozen_api_fail_closed() {
        let root = temp_root("fail");
        let (plan, write_id) = test_plan(b"rewritten");
        let watched = crate::plan::collect_watched_paths(&plan);
        let lock = GlobalPromotionLock::new();
        let guard = lock.try_lock().expect("held");
        assert!(matches!(
            build_apply_session(&root, &lock, &watched),
            Err(ApplyError::LockContention)
        ));
        drop(guard);

        let mut session = build_apply_session(&root, &lock, &watched).expect("session");
        let mut wrong = BTreeMap::new();
        wrong.insert(write_id, b"wrong bytes".to_vec());
        assert!(matches!(
            session.apply_step(ApplyRequest {
                plan: &plan,
                step_id: "extract-app-run",
                contents: &wrong,
                observed_api: &plan.steps[0].frozen_api,
            }),
            Err(ApplyError::ContentMismatch { .. })
        ));
        let correct = BTreeMap::new();
        assert!(matches!(
            session.apply_step(ApplyRequest {
                plan: &plan,
                step_id: "extract-app-run",
                contents: &correct,
                observed_api: &[],
            }),
            Err(ApplyError::FrozenApiViolation { .. })
        ));
        let quarantine = session
            .quarantine_worktree("extract-app-run", "verification failed")
            .expect("quarantine");
        assert!(!quarantine.force_removed);
        assert!(session.is_quarantined());
        assert!(root.join("src/app.ts").exists(), "bytes preserved");
        drop(session);
        std::fs::remove_dir_all(&root).expect("cleanup");
    }
}

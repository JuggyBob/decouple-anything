#![forbid(unsafe_code)]

//! Content-addressed receipts for apply, undo and quarantine.
//!
//! All vectors are sorted and all content IDs follow RFC 8785 JCS over the
//! receipt with its own `contentId` removed.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::apply::error::ApplyError;
use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::CONTRACT_VERSION;
use crate::model::content_id_without_self;

fn placeholder_id() -> Result<ContentId, ApplyError> {
    Ok(ContentId::new(format!("sha256:{}", "0".repeat(64)))?)
}

/// Evidence that one staged step was applied under the promotion lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyReceipt {
    pub contract_version: String,
    pub content_id: ContentId,
    pub plan_content_id: ContentId,
    pub step_id: String,
    pub step_index: u64,
    pub writes_applied: Vec<String>,
    pub deletes_applied: Vec<String>,
    pub symlinks_applied: Vec<String>,
    pub bridges_installed: Vec<String>,
    pub bridges_expired: Vec<String>,
    pub pre_state_manifest_content_id: ContentId,
    pub frozen_api_verified: bool,
    pub byte_exact: bool,
    pub global_promotion_lock: bool,
}

/// Grouped constructor inputs for an apply receipt.
pub struct ApplyReceiptParts {
    pub plan_content_id: ContentId,
    pub step_id: String,
    pub step_index: u64,
    pub writes_applied: Vec<String>,
    pub deletes_applied: Vec<String>,
    pub symlinks_applied: Vec<String>,
    pub bridges_installed: Vec<String>,
    pub bridges_expired: Vec<String>,
    pub pre_state_manifest_content_id: ContentId,
    pub frozen_api_verified: bool,
}

impl ApplyReceipt {
    pub fn new(parts: ApplyReceiptParts) -> Result<Self, ApplyError> {
        let mut receipt = Self {
            contract_version: CONTRACT_VERSION.to_owned(),
            content_id: placeholder_id()?,
            plan_content_id: parts.plan_content_id,
            step_id: parts.step_id,
            step_index: parts.step_index,
            writes_applied: parts.writes_applied,
            deletes_applied: parts.deletes_applied,
            symlinks_applied: parts.symlinks_applied,
            bridges_installed: parts.bridges_installed,
            bridges_expired: parts.bridges_expired,
            pre_state_manifest_content_id: parts.pre_state_manifest_content_id,
            frozen_api_verified: parts.frozen_api_verified,
            byte_exact: true,
            global_promotion_lock: true,
        };
        receipt.sort();
        receipt.content_id = content_id_without_self(&receipt)?;
        Ok(receipt)
    }

    fn sort(&mut self) {
        self.writes_applied.sort();
        self.deletes_applied.sort();
        self.symlinks_applied.sort();
        self.bridges_installed.sort();
        self.bridges_expired.sort();
    }

    pub fn validate(&self) -> Result<(), ApplyError> {
        if self.contract_version != CONTRACT_VERSION
            || !self.byte_exact
            || !self.global_promotion_lock
        {
            return Err(ApplyError::InvalidPlan {
                field: "receipt constants",
            });
        }
        if content_id_without_self(self)? != self.content_id {
            return Err(ApplyError::InvalidPlan {
                field: "receipt contentId",
            });
        }
        Ok(())
    }
}

/// Evidence that a step was restored byte-for-byte and may be promoted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UndoReceipt {
    pub contract_version: String,
    pub content_id: ContentId,
    pub step_id: String,
    pub restored_paths: Vec<String>,
    pub removed_paths: Vec<String>,
    pub ok: bool,
    pub mismatches: Vec<String>,
    pub byte_exact: bool,
    pub global_promotion_lock: bool,
}

impl UndoReceipt {
    pub fn new(
        step_id: String,
        restored_paths: Vec<String>,
        removed_paths: Vec<String>,
        mismatches: Vec<String>,
    ) -> Result<Self, ApplyError> {
        let mut restored_paths = restored_paths;
        let mut removed_paths = removed_paths;
        let mut mismatches = mismatches;
        restored_paths.sort();
        removed_paths.sort();
        mismatches.sort();
        let ok = mismatches.is_empty();
        let mut receipt = Self {
            contract_version: CONTRACT_VERSION.to_owned(),
            content_id: placeholder_id()?,
            step_id,
            restored_paths,
            removed_paths,
            ok,
            mismatches,
            byte_exact: true,
            global_promotion_lock: true,
        };
        receipt.content_id = content_id_without_self(&receipt)?;
        Ok(receipt)
    }

    pub fn validate(&self) -> Result<(), ApplyError> {
        if self.contract_version != CONTRACT_VERSION
            || !self.byte_exact
            || !self.global_promotion_lock
            || self.ok != self.mismatches.is_empty()
        {
            return Err(ApplyError::InvalidPlan {
                field: "undo receipt",
            });
        }
        if content_id_without_self(self)? != self.content_id {
            return Err(ApplyError::InvalidPlan {
                field: "undo receipt contentId",
            });
        }
        Ok(())
    }
}

/// A contained worktree is marked preserved, never force-removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuarantineRecord {
    pub contract_version: String,
    pub content_id: ContentId,
    pub id: String,
    pub step_id: String,
    pub reason: String,
    pub preserved_paths: Vec<String>,
    pub force_removed: bool,
}

impl QuarantineRecord {
    pub fn new(
        id: String,
        step_id: String,
        reason: String,
        preserved_paths: Vec<String>,
    ) -> Result<Self, ApplyError> {
        let mut preserved_paths = preserved_paths;
        preserved_paths.sort();
        let mut record = Self {
            contract_version: CONTRACT_VERSION.to_owned(),
            content_id: placeholder_id()?,
            id,
            step_id,
            reason,
            preserved_paths,
            force_removed: false,
        };
        record.content_id = content_id_without_self(&record)?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), ApplyError> {
        if self.contract_version != CONTRACT_VERSION || self.force_removed {
            return Err(ApplyError::InvalidPlan {
                field: "quarantine constants",
            });
        }
        if content_id_without_self(self)? != self.content_id {
            return Err(ApplyError::InvalidPlan {
                field: "quarantine contentId",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(seed: char) -> ContentId {
        ContentId::new(format!("sha256:{}", seed.to_string().repeat(64))).expect("id")
    }

    #[test]
    fn receipts_are_content_addressed_and_valid() {
        let apply = ApplyReceipt::new(ApplyReceiptParts {
            plan_content_id: id('1'),
            step_id: "step".to_owned(),
            step_index: 0,
            writes_applied: vec!["b".to_owned(), "a".to_owned()],
            deletes_applied: Vec::new(),
            symlinks_applied: Vec::new(),
            bridges_installed: Vec::new(),
            bridges_expired: Vec::new(),
            pre_state_manifest_content_id: id('2'),
            frozen_api_verified: true,
        })
        .expect("apply receipt");
        assert!(apply.validate().is_ok());
        assert_eq!(apply.writes_applied, vec!["a".to_owned(), "b".to_owned()]);

        let undo = UndoReceipt::new(
            "step".to_owned(),
            vec!["a".to_owned()],
            Vec::new(),
            Vec::new(),
        )
        .expect("undo receipt");
        assert!(undo.validate().is_ok());

        let quarantine = QuarantineRecord::new(
            "q-1".to_owned(),
            "step".to_owned(),
            "failed verification".to_owned(),
            vec!["a".to_owned()],
        )
        .expect("quarantine");
        assert!(quarantine.validate().is_ok());
        assert!(!quarantine.force_removed);
    }
}

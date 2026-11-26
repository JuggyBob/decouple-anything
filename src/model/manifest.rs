#![forbid(unsafe_code)]

//! Byte-exact file manifest used by apply/undo. A `BTreeMap` gives stable
//! path ordering without any filesystem access in this module.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::CONTRACT_VERSION;
use crate::model::common::reason_codes_are_canonical;
use crate::model::error::ModelError;
use crate::model::jcs::content_id_without_self;
use crate::model::validate::{is_valid_mode, is_valid_relative_path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileManifest {
    pub contract_version: String,
    pub content_id: ContentId,
    pub entries: BTreeMap<String, ManifestEntry>,
}

impl FileManifest {
    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|id| id == self.content_id)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.contract_version != CONTRACT_VERSION {
            return Err(ModelError::InvalidStructure("contractVersion"));
        }
        if self.entries.is_empty() || self.entries.len() > 500 {
            return Err(ModelError::InvalidStructure("manifest entries"));
        }
        for (path, entry) in &self.entries {
            if !is_valid_relative_path(path) {
                return Err(ModelError::InvalidStructure("manifest path"));
            }
            entry.validate()?;
        }
        Ok(())
    }

    /// Path-ordered entry iterator supplied directly by `BTreeMap`.
    pub fn sorted_paths(&self) -> impl Iterator<Item = &String> {
        self.entries.keys()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestEntry {
    pub kind: ManifestKind,
    pub content_id: ContentId,
    pub mode: String,
    pub bytes: u64,
    pub target: Option<String>,
    pub redaction_codes: Vec<String>,
}

impl ManifestEntry {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_valid_mode(&self.mode) {
            return Err(ModelError::InvalidStructure("manifest mode"));
        }
        if self.kind == ManifestKind::Symlink {
            let target = self
                .target
                .as_deref()
                .ok_or(ModelError::InvalidStructure("symlink target"))?;
            if !is_valid_relative_path(target) || self.bytes != 0 {
                return Err(ModelError::InvalidStructure("symlink entry"));
            }
        } else if self.target.is_some() {
            return Err(ModelError::InvalidStructure("regular file target"));
        }
        if self.bytes > 8 * 1024 * 1024 {
            return Err(ModelError::InvalidStructure("manifest entry bytes"));
        }
        if !reason_codes_are_canonical(&self.redaction_codes) {
            return Err(ModelError::InvalidStructure("redactionCodes"));
        }
        Ok(())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum ManifestKind {
    File,
    Symlink,
}

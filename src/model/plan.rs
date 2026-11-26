#![forbid(unsafe_code)]

//! Canonical seam plan: step contracts, change sets and rollback receipts.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::status::CONTRACT_VERSION;
use crate::model::error::ModelError;
use crate::model::jcs::content_id_without_self;
use crate::model::validate::{
    is_sorted_unique_by, is_sorted_unique_strings, is_unit_closed, is_valid_kebab_id,
    is_valid_mode, is_valid_relative_path,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeamPlan {
    pub contract_version: String,
    pub content_id: ContentId,
    pub graph_content_id: ContentId,
    pub previous_content_id: Option<ContentId>,
    pub steps: Vec<StepContract>,
}

impl SeamPlan {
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
        if self.previous_content_id.is_some() {
            return Err(ModelError::InvalidStructure("previousContentId"));
        }
        if self.steps.is_empty() {
            return Err(ModelError::InvalidStructure("steps"));
        }
        if !is_sorted_unique_by(&self.steps, |left, right| left.index.cmp(&right.index)) {
            return Err(ModelError::InvalidStructure("steps x-ordering index"));
        }
        for step in &self.steps {
            step.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StepContract {
    pub step_id: String,
    pub index: u64,
    pub title: String,
    pub rationale: String,
    pub seam_score: f64,
    pub frozen_api: Vec<String>,
    pub input_node_ids: Vec<String>,
    pub change_set: ChangeSet,
    pub verification: Verification,
    pub rollback: Rollback,
}

impl StepContract {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_valid_kebab_id(&self.step_id) {
            return Err(ModelError::InvalidStructure("stepId"));
        }
        if self.title.is_empty() || self.title.len() > 256 {
            return Err(ModelError::InvalidStructure("title"));
        }
        if self.rationale.is_empty() || self.rationale.len() > 4096 {
            return Err(ModelError::InvalidStructure("rationale"));
        }
        if !is_unit_closed(self.seam_score) {
            return Err(ModelError::InvalidStructure("seamScore"));
        }
        if !is_sorted_unique_strings(&self.frozen_api)
            || !is_sorted_unique_strings(&self.input_node_ids)
        {
            return Err(ModelError::InvalidStructure("frozenApi or inputNodeIds"));
        }
        self.change_set.validate()?;
        self.verification.validate()?;
        self.rollback.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeSet {
    pub content_id: ContentId,
    pub writes: Vec<FileWrite>,
    pub deletes: Vec<String>,
    pub symlinks: Vec<SymlinkWrite>,
    pub bridges: Vec<Bridge>,
}

impl ChangeSet {
    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|id| id == self.content_id)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_sorted_unique_by(&self.writes, |left, right| left.path.cmp(&right.path)) {
            return Err(ModelError::InvalidStructure("writes x-ordering path"));
        }
        if !is_sorted_unique_strings(&self.deletes) {
            return Err(ModelError::InvalidStructure("deletes x-ordering"));
        }
        if !is_sorted_unique_by(&self.symlinks, |left, right| left.path.cmp(&right.path)) {
            return Err(ModelError::InvalidStructure("symlinks x-ordering path"));
        }
        if !is_sorted_unique_by(&self.bridges, |left, right| left.path.cmp(&right.path)) {
            return Err(ModelError::InvalidStructure("bridges x-ordering path"));
        }
        for write in &self.writes {
            if !is_valid_relative_path(&write.path) || !is_valid_mode(&write.mode) {
                return Err(ModelError::InvalidStructure("file write"));
            }
        }
        for path in &self.deletes {
            if !is_valid_relative_path(path) {
                return Err(ModelError::InvalidStructure("delete path"));
            }
        }
        for link in &self.symlinks {
            if !is_valid_relative_path(&link.path) || !is_valid_relative_path(&link.target) {
                return Err(ModelError::InvalidStructure("symlink"));
            }
        }
        for bridge in &self.bridges {
            if !is_valid_relative_path(&bridge.path) || !is_valid_relative_path(&bridge.target) {
                return Err(ModelError::InvalidStructure("bridge"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileWrite {
    pub path: String,
    pub content_id: ContentId,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SymlinkWrite {
    pub path: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Bridge {
    pub path: String,
    pub target: String,
    pub content_id: ContentId,
    pub expires_at_step: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Verification {
    pub parity_precheck: bool,
    pub parity_postcheck: bool,
    pub perf_compare: bool,
    pub commands: Vec<CommandSpec>,
}

impl Verification {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_sorted_unique_by(&self.commands, |left, right| {
            left.program
                .cmp(&right.program)
                .then_with(|| left.args.cmp(&right.args))
        }) {
            return Err(ModelError::InvalidStructure("commands x-ordering"));
        }
        for command in &self.commands {
            command.validate()?;
        }
        Ok(())
    }
}

/// Absolute allowlisted program plus argv only; never a shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl CommandSpec {
    pub fn validate(&self) -> Result<(), ModelError> {
        let program_bytes = self.program.as_bytes();
        let unix_absolute = self.program.starts_with('/');
        let windows_absolute = program_bytes.len() >= 3
            && program_bytes[0].is_ascii_alphabetic()
            && program_bytes[1] == b':'
            && matches!(program_bytes[2], b'\\' | b'/');
        if self.program.is_empty()
            || self.program.len() > 1024
            || !(unix_absolute || windows_absolute)
            || self.program.contains('\0')
        {
            return Err(ModelError::InvalidStructure(
                "program must be an absolute path",
            ));
        }
        if self
            .args
            .iter()
            .any(|arg| arg.len() > 16384 || arg.contains('\0'))
        {
            return Err(ModelError::InvalidStructure("argv"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rollback {
    pub pre_state_manifest_content_id: ContentId,
    pub byte_exact: bool,
    pub global_promotion_lock: bool,
}

impl Rollback {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !self.byte_exact || !self.global_promotion_lock {
            return Err(ModelError::InvalidStructure("rollback constants"));
        }
        Ok(())
    }
}

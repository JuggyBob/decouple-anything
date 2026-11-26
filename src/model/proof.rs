#![forbid(unsafe_code)]

//! Canonical proof stage: the last link of the hash chain. It records only
//! content IDs and canonical scopes, never raw holdout bytes or tool output.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::UnverifiedCase;
use crate::contracts::status::{CONTRACT_VERSION, GateVerdict};
use crate::model::common::reason_codes_are_canonical;
use crate::model::error::ModelError;
use crate::model::gate::GateHonesty;
use crate::model::jcs::content_id_without_self;
use crate::model::validate::is_sorted_unique_by;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Proof {
    pub contract_version: String,
    pub content_id: ContentId,
    pub baseline_content_id: ContentId,
    pub lock_content_id: ContentId,
    pub previous_content_id: Option<ContentId>,
    pub gate_verdict: GateVerdict,
    pub gate_content_id: ContentId,
    pub evidence: Vec<ProofEvidence>,
    pub reason_codes: Vec<String>,
    pub honesty: GateHonesty,
    pub unverified: Vec<UnverifiedCase>,
}

impl Proof {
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
        if !is_sorted_unique_by(&self.evidence, |left, right| left.name.cmp(&right.name)) {
            return Err(ModelError::InvalidStructure("evidence x-ordering name"));
        }
        for item in &self.evidence {
            item.validate()?;
        }
        if !reason_codes_are_canonical(&self.reason_codes) {
            return Err(ModelError::InvalidStructure("reasonCodes"));
        }
        if !self.honesty.is_valid() {
            return Err(ModelError::Honesty(self.honesty.scope.clone()));
        }
        if !is_sorted_unique_by(&self.unverified, |left, right| {
            left.case_id
                .cmp(&right.case_id)
                .then_with(|| left.reason.cmp(&right.reason))
        }) {
            return Err(ModelError::InvalidStructure("unverified x-ordering"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofEvidence {
    pub name: String,
    pub content_id: ContentId,
    pub redacted: bool,
}

impl ProofEvidence {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.name.is_empty() || self.name.len() > 256 {
            return Err(ModelError::InvalidStructure("evidence name"));
        }
        Ok(())
    }
}

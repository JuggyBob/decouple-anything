#![forbid(unsafe_code)]

//! Canonical parity lock. Holdout bytes are never embedded; only content IDs
//! and frozen honesty scopes are recorded.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::{HonestyScope, UnverifiedCase};
use crate::contracts::status::CONTRACT_VERSION;
use crate::model::common::{EffectKind, Language, Split, SurvivorClass};
use crate::model::error::ModelError;
use crate::model::jcs::{checksum_without_self, content_id_without_self};
use crate::model::validate::{is_sorted_unique_by, is_unit_closed, is_valid_case_id};

/// Minimum mutation kill rate below which the lock is `WEAK_LOCK`.
pub const MINIMUM_KILL_RATE: f64 = 0.9;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParityLock {
    pub contract_version: String,
    pub content_id: ContentId,
    pub graph_content_id: ContentId,
    pub plan_content_id: ContentId,
    pub previous_content_id: ContentId,
    pub pre_call_inputs: Vec<ValueRecord>,
    pub post_call_arg_state: Vec<ValueRecord>,
    pub effects: Vec<Effect>,
    pub cases: Vec<CaseRecord>,
    pub mutation: MutationSummary,
    pub survivors: Vec<Survivor>,
    pub integrity_checksum: String,
    pub honesty: HonestyScope,
    pub unverified: Vec<UnverifiedCase>,
}

impl ParityLock {
    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|id| id == self.content_id)
    }

    pub fn compute_integrity_checksum(&self) -> Result<String, ModelError> {
        checksum_without_self(self)
    }

    pub fn integrity_is_valid(&self) -> bool {
        self.compute_integrity_checksum()
            .is_ok_and(|checksum| checksum == self.integrity_checksum)
    }

    /// Count of stable train + holdout cases actually replayed.
    pub fn stable_case_count(&self) -> u64 {
        self.cases
            .iter()
            .filter(|case| !case.excluded && case.stable_case_count_contribution == 1)
            .count() as u64
    }

    /// `WEAK_LOCK` when the kill rate is below 0.90 or an unreviewed survivor
    /// lies in a touched function. `equivalent` is a classification, not a
    /// kill; `not_viable` is reported separately.
    pub fn is_weak_lock(&self) -> bool {
        self.mutation.kill_rate < MINIMUM_KILL_RATE
            || self.survivors.iter().any(|survivor| {
                survivor.touched_function
                    && !survivor.reviewed
                    && survivor.classification == SurvivorClass::Unreviewed
            })
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.contract_version != CONTRACT_VERSION {
            return Err(ModelError::InvalidStructure("contractVersion"));
        }
        if !self.integrity_is_valid() {
            return Err(ModelError::InvalidStructure("integrityChecksum"));
        }
        if self.pre_call_inputs.is_empty() && self.post_call_arg_state.is_empty() {
            return Err(ModelError::InvalidStructure("value records"));
        }
        if !is_sorted_unique_by(&self.pre_call_inputs, |left, right| {
            left.name.cmp(&right.name)
        }) || !is_sorted_unique_by(&self.post_call_arg_state, |left, right| {
            left.name.cmp(&right.name)
        }) {
            return Err(ModelError::InvalidStructure(
                "value records x-ordering name",
            ));
        }
        if !is_sorted_unique_by(&self.effects, |left, right| {
            left.kind
                .cmp(&right.kind)
                .then_with(|| left.name.cmp(&right.name))
        }) {
            return Err(ModelError::InvalidStructure("effects x-ordering kind,name"));
        }
        if self.cases.is_empty()
            || !is_sorted_unique_by(&self.cases, |left, right| left.case_id.cmp(&right.case_id))
        {
            return Err(ModelError::InvalidStructure("cases x-ordering caseId"));
        }
        for case in &self.cases {
            case.validate()?;
        }
        self.mutation.validate()?;
        if !is_sorted_unique_by(&self.survivors, |left, right| {
            left.mutation_id.cmp(&right.mutation_id)
        }) {
            return Err(ModelError::InvalidStructure(
                "survivors x-ordering mutationId",
            ));
        }
        if !self.honesty.is_valid() {
            return Err(ModelError::Honesty(self.honesty.scope.clone()));
        }
        if self.honesty.recorded_cases != self.stable_case_count() {
            return Err(ModelError::Honesty(
                "recordedCases does not match stable cases".into(),
            ));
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
pub struct ValueRecord {
    pub name: String,
    pub content_id: ContentId,
    pub redacted: bool,
}

impl ValueRecord {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.name.is_empty() || self.name.len() > 256 {
            return Err(ModelError::InvalidStructure("value record name"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Effect {
    pub kind: EffectKind,
    pub name: String,
    pub content_id: ContentId,
}

impl Effect {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.name.is_empty() || self.name.len() > 256 {
            return Err(ModelError::InvalidStructure("effect name"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseRecord {
    pub case_id: String,
    pub split: Split,
    pub language: Language,
    pub seed: u64,
    pub stable_case_count_contribution: u8,
    pub input_content_id: ContentId,
    pub expected_trace_content_id: ContentId,
    pub observed_trace_content_id: ContentId,
    pub stable_replays: u64,
    pub excluded: bool,
}

impl CaseRecord {
    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_valid_case_id(&self.case_id) {
            return Err(ModelError::InvalidStructure("caseId"));
        }
        if self.stable_case_count_contribution > 1 {
            return Err(ModelError::InvalidStructure("stableCaseCountContribution"));
        }
        if self.stable_replays < 2 {
            return Err(ModelError::InvalidStructure("stableReplays"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MutationSummary {
    pub total: u64,
    pub killed: u64,
    pub survived: u64,
    pub timed_out: u64,
    pub not_viable: u64,
    pub equivalent: u64,
    pub kill_rate: f64,
}

impl MutationSummary {
    pub fn accounted(&self) -> u64 {
        self.killed + self.survived + self.timed_out + self.not_viable + self.equivalent
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if !is_unit_closed(self.kill_rate) {
            return Err(ModelError::InvalidStructure("killRate"));
        }
        if self.accounted() > self.total {
            return Err(ModelError::InvalidStructure("mutation totals"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Survivor {
    pub mutation_id: String,
    pub function_id: String,
    pub touched_function: bool,
    pub reviewed: bool,
    pub classification: SurvivorClass,
}

impl Survivor {
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.mutation_id.is_empty()
            || self.mutation_id.len() > 256
            || self.function_id.is_empty()
            || self.function_id.len() > 256
        {
            return Err(ModelError::InvalidStructure("survivor identifiers"));
        }
        Ok(())
    }
}

/// True when the parity honesty scope is exactly the frozen wording.
pub fn parity_honesty_is_canonical(scope: &str, recorded_cases: u64) -> bool {
    crate::contracts::honesty::parity_scope_is_valid(scope, recorded_cases)
}

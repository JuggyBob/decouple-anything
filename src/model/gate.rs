#![forbid(unsafe_code)]

//! Canonical gate result: total, fail-closed mapping over the five-stage
//! hash chain. Status, verdict and exit code all come from `src/contracts`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::envelope::Layer;
use crate::contracts::hash_chain::{ContentId, HashChain};
use crate::contracts::honesty::{UnverifiedCase, parity_scope};
use crate::contracts::status::{
    CONTRACT_VERSION, Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus,
    gate_status, gate_verdict,
};
use crate::model::common::reason_codes_are_canonical;
use crate::model::error::ModelError;
use crate::model::jcs::content_id_without_self;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GateResult {
    pub contract_version: String,
    pub content_id: ContentId,
    pub layer: Layer,
    pub verdict: GateVerdict,
    pub exit_code: i32,
    pub status: TopLevelStatus,
    pub confidence: Confidence,
    pub coupling_accepted: bool,
    pub parity_verdict: ParityVerdict,
    pub perf_verdict: PerfVerdict,
    pub hash_chain: HashChain,
    pub reason_codes: Vec<String>,
    pub honesty: GateHonesty,
    pub unverified: Vec<UnverifiedCase>,
}

impl GateResult {
    /// Construct with the frozen total gate mapping; no flag can override it.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        content_id: ContentId,
        confidence: Confidence,
        coupling_accepted: bool,
        parity_verdict: ParityVerdict,
        perf_verdict: PerfVerdict,
        hash_chain: HashChain,
        reason_codes: Vec<String>,
        honesty: GateHonesty,
        unverified: Vec<UnverifiedCase>,
    ) -> Self {
        let verdict = gate_verdict(coupling_accepted, parity_verdict, perf_verdict);
        let status = gate_status(verdict);
        Self {
            contract_version: CONTRACT_VERSION.to_owned(),
            content_id,
            layer: Layer::Gate,
            verdict,
            exit_code: verdict.exit_code(),
            status,
            confidence,
            coupling_accepted,
            parity_verdict,
            perf_verdict,
            hash_chain,
            reason_codes,
            honesty,
            unverified,
        }
    }

    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|id| id == self.content_id)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.contract_version != CONTRACT_VERSION || self.layer != Layer::Gate {
            return Err(ModelError::InvalidStructure("contractVersion or layer"));
        }
        let expected = gate_verdict(
            self.coupling_accepted,
            self.parity_verdict,
            self.perf_verdict,
        );
        if self.verdict != expected || self.status != gate_status(expected) {
            return Err(ModelError::InvalidStructure("gate mapping"));
        }
        if self.exit_code != self.verdict.exit_code() {
            return Err(ModelError::InvalidStructure("exitCode"));
        }
        if !self.hash_chain.has_unique_stages() {
            return Err(ModelError::InvalidStructure("hashChain duplicate stages"));
        }
        if !reason_codes_are_canonical(&self.reason_codes) {
            return Err(ModelError::InvalidStructure("reasonCodes"));
        }
        if !self.honesty.is_valid() {
            return Err(ModelError::Honesty(self.honesty.scope.clone()));
        }
        if !crate::model::validate::is_sorted_unique_by(&self.unverified, |left, right| {
            left.case_id
                .cmp(&right.case_id)
                .then_with(|| left.reason.cmp(&right.reason))
        }) {
            return Err(ModelError::InvalidStructure("unverified x-ordering"));
        }
        Ok(())
    }
}

/// Gate honesty carries the parity scope plus both stable counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GateHonesty {
    pub scope: String,
    pub recorded_cases: u64,
    pub recorded_workloads: u64,
}

impl GateHonesty {
    pub fn new(recorded_cases: u64, recorded_workloads: u64) -> Result<Self, ModelError> {
        if recorded_cases == 0 || recorded_workloads == 0 {
            return Err(ModelError::Honesty("counts must be at least one".into()));
        }
        Ok(Self {
            scope: parity_scope(recorded_cases)
                .map_err(|error| ModelError::Honesty(error.to_string()))?,
            recorded_cases,
            recorded_workloads,
        })
    }

    pub fn is_valid(&self) -> bool {
        crate::contracts::honesty::parity_scope_is_valid(&self.scope, self.recorded_cases)
            && self.recorded_workloads >= 1
    }
}

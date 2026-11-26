#![forbid(unsafe_code)]

//! Gate evidence: the canonical result plus mutation strength and survivors.
//!
//! Only content IDs from a successfully opened sealed holdout set are carried
//! here. Holdout bytes, expected traces and case-specific metadata are never
//! embedded in a result, log or report.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::hash_chain::ContentId;
use crate::gate::holdout::HoldoutCaseDigest;
use crate::model::GateResult;
use crate::model::error::ModelError;
use crate::model::jcs::content_id_without_self;
use crate::model::parity::{MutationSummary, Survivor};
use crate::model::validate::is_sorted_unique_by;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GateEvidence {
    pub result: GateResult,
    pub mutation: MutationSummary,
    pub survivors: Vec<Survivor>,
    pub holdout_cases: Vec<HoldoutCaseDigest>,
    pub content_id: ContentId,
}

impl GateEvidence {
    pub fn new(
        result: GateResult,
        mutation: MutationSummary,
        mut survivors: Vec<Survivor>,
        mut holdout_cases: Vec<HoldoutCaseDigest>,
    ) -> Result<Self, ModelError> {
        result.validate()?;
        mutation.validate()?;
        survivors.sort_by(|left, right| left.mutation_id.cmp(&right.mutation_id));
        survivors.dedup_by(|left, right| left.mutation_id == right.mutation_id);
        holdout_cases.sort_by(|left, right| left.case_id.cmp(&right.case_id));
        holdout_cases.dedup_by(|left, right| left.case_id == right.case_id);
        for survivor in &survivors {
            survivor.validate()?;
        }
        for case in &holdout_cases {
            case.validate()?;
        }
        let mut evidence = Self {
            result,
            mutation,
            survivors,
            holdout_cases,
            content_id: ContentId::new(format!("sha256:{}", "0".repeat(64)))
                .map_err(|_| ModelError::InvalidContentId)?,
        };
        evidence.content_id = evidence.compute_content_id()?;
        Ok(evidence)
    }

    pub fn compute_content_id(&self) -> Result<ContentId, ModelError> {
        content_id_without_self(self)
    }

    pub fn content_id_is_valid(&self) -> bool {
        self.compute_content_id()
            .is_ok_and(|expected| expected == self.content_id)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        self.result.validate()?;
        self.mutation.validate()?;
        if !is_sorted_unique_by(&self.survivors, |left, right| {
            left.mutation_id.cmp(&right.mutation_id)
        }) {
            return Err(ModelError::InvalidStructure("survivors x-ordering"));
        }
        if !is_sorted_unique_by(&self.holdout_cases, |left, right| {
            left.case_id.cmp(&right.case_id)
        }) {
            return Err(ModelError::InvalidStructure("holdoutCases x-ordering"));
        }
        for survivor in &self.survivors {
            survivor.validate()?;
        }
        for case in &self.holdout_cases {
            case.validate()?;
        }
        if !self.content_id_is_valid() {
            return Err(ModelError::InvalidStructure("evidence contentId"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::hash_chain::HashChain;
    use crate::contracts::honesty::parity_scope;
    use crate::contracts::status::{Confidence, GateVerdict, ParityVerdict, PerfVerdict};
    use crate::model::common::SurvivorClass;
    use crate::model::gate::GateHonesty;

    fn content_id(byte: u8) -> ContentId {
        ContentId::new(format!("sha256:{}", byte.to_string().repeat(64))).expect("content id")
    }

    fn chain() -> HashChain {
        HashChain {
            graph: content_id(1),
            plan: content_id(2),
            lock: content_id(3),
            baseline: content_id(4),
            proof: content_id(5),
        }
    }

    fn result() -> GateResult {
        let honesty = GateHonesty::new(12, 4).expect("honesty");
        let mut result = GateResult::new(
            content_id(0),
            Confidence::High,
            true,
            ParityVerdict::Parity,
            PerfVerdict::Unchanged,
            chain(),
            vec!["GATE_PASS".to_owned()],
            honesty,
            Vec::new(),
        );
        result.content_id = result.compute_content_id().expect("content id");
        result
    }

    fn mutation() -> MutationSummary {
        MutationSummary {
            total: 10,
            killed: 10,
            survived: 0,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate: 1.0,
        }
    }

    #[test]
    fn evidence_normalizes_order_and_hashes() {
        let survivor = Survivor {
            mutation_id: "m-1".to_owned(),
            function_id: "f-1".to_owned(),
            touched_function: true,
            reviewed: true,
            classification: SurvivorClass::Equivalent,
        };
        let case = HoldoutCaseDigest {
            case_id: "01".to_owned(),
            input_content_id: content_id(6),
            expected_trace_content_id: content_id(7),
        };
        let evidence = GateEvidence::new(
            result(),
            mutation(),
            vec![survivor.clone(), survivor.clone()],
            vec![case.clone(), case.clone()],
        )
        .expect("evidence");
        assert_eq!(evidence.survivors.len(), 1);
        assert_eq!(evidence.holdout_cases.len(), 1);
        assert!(evidence.content_id_is_valid());
        assert!(evidence.validate().is_ok());
        assert_eq!(evidence.result.verdict, GateVerdict::Pass);
        assert_eq!(
            parity_scope(12).expect("scope"),
            evidence.result.honesty.scope
        );
    }

    #[test]
    fn evidence_rejects_bad_survivor_and_bad_result() {
        let bad_survivor = Survivor {
            mutation_id: String::new(),
            function_id: "f".to_owned(),
            touched_function: false,
            reviewed: false,
            classification: SurvivorClass::Unreviewed,
        };
        assert!(GateEvidence::new(result(), mutation(), vec![bad_survivor], Vec::new()).is_err());
        let mut invalid_result = result();
        invalid_result.verdict = GateVerdict::FailPerf;
        assert!(GateEvidence::new(invalid_result, mutation(), Vec::new(), Vec::new()).is_err());
    }

    #[test]
    fn evidence_rejects_bad_holdout_digest_and_duplicate_order() {
        let bad_case = HoldoutCaseDigest {
            case_id: "99".to_owned(),
            input_content_id: content_id(6),
            expected_trace_content_id: content_id(7),
        };
        assert!(GateEvidence::new(result(), mutation(), Vec::new(), vec![bad_case]).is_err());

        let first = HoldoutCaseDigest {
            case_id: "01".to_owned(),
            input_content_id: content_id(6),
            expected_trace_content_id: content_id(7),
        };
        let second = HoldoutCaseDigest {
            case_id: "02".to_owned(),
            input_content_id: content_id(8),
            expected_trace_content_id: content_id(9),
        };
        let mut evidence = GateEvidence::new(
            result(),
            mutation(),
            Vec::new(),
            vec![first.clone(), second],
        )
        .expect("evidence");
        evidence.holdout_cases[1].case_id = first.case_id;
        assert!(evidence.validate().is_err());
        evidence.holdout_cases[1].case_id = "02".to_owned();
        evidence.content_id = content_id(0);
        assert!(evidence.validate().is_err());
    }
}

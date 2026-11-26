#![forbid(unsafe_code)]

//! Total gate evaluation, evidence construction and promotion-lock binding.

use std::collections::BTreeSet;

use thiserror::Error;

use crate::contracts::hash_chain::{ContentId, HashChain, is_valid as is_valid_content_id};
use crate::contracts::honesty::UnverifiedCase;
use crate::contracts::status::{Confidence, GateVerdict, ParityVerdict, PerfVerdict};
use crate::gate::evidence::GateEvidence;
use crate::gate::holdout::{AtomicHoldoutOpening, HoldoutCaseDigest};
use crate::gate::mapping::{
    GateControls, fail_closed_parity, is_non_overridable, mapping_reason_code, total_mapping,
};
use crate::model::chain::chain_is_ordered;
use crate::model::common::SurvivorClass;
use crate::model::error::ModelError;
use crate::model::gate::{GateHonesty, GateResult};
use crate::model::parity::{MINIMUM_KILL_RATE, MutationSummary, Survivor};
use crate::security::error::SecurityError;
use crate::security::promotion::{GlobalPromotionLock, PromotionGuard};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GateError {
    #[error("gate model validation failed: {0}")]
    Model(#[from] ModelError),
    #[error("global promotion lock contention; no gate result released")]
    PromotionLockContention,
}

impl From<SecurityError> for GateError {
    fn from(error: SecurityError) -> Self {
        match error {
            SecurityError::LockContention => Self::PromotionLockContention,
            other => Self::Model(ModelError::InvalidStructure(match other {
                SecurityError::LockContention => "lock",
                _ => "security",
            })),
        }
    }
}

/// All inputs are untrusted data. No field is an authorization grant.
#[derive(Debug, Clone, PartialEq)]
pub struct GateInputs {
    pub coupling_accepted: bool,
    pub parity_verdict: ParityVerdict,
    pub perf_verdict: PerfVerdict,
    pub hash_chain: HashChain,
    pub claimed_honesty_scope: String,
    pub recorded_cases: u64,
    pub recorded_workloads: u64,
    pub unverified: Vec<UnverifiedCase>,
    pub mutation: MutationSummary,
    pub survivors: Vec<Survivor>,
    pub holdout_cases: Vec<HoldoutCaseDigest>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GateEvaluation {
    pub result: GateResult,
    pub evidence: GateEvidence,
    pub override_refused: bool,
}

fn normalize_unverified(mut cases: Vec<UnverifiedCase>) -> Vec<UnverifiedCase> {
    cases.sort_by(|left, right| {
        left.case_id
            .cmp(&right.case_id)
            .then_with(|| left.reason.cmp(&right.reason))
    });
    cases.dedup_by(|left, right| left.case_id == right.case_id && left.reason == right.reason);
    cases
}

fn normalize_survivors(mut survivors: Vec<Survivor>) -> Vec<Survivor> {
    survivors.sort_by(|left, right| left.mutation_id.cmp(&right.mutation_id));
    survivors.dedup_by(|left, right| left.mutation_id == right.mutation_id);
    survivors
}

/// Compute a total, fail-closed result. Flags and tokens are recorded but
/// never change the mapping.
pub fn evaluate(inputs: GateInputs, controls: &GateControls) -> Result<GateEvaluation, GateError> {
    let honesty = GateHonesty::new(inputs.recorded_cases, inputs.recorded_workloads)?;
    let mut reasons = BTreeSet::new();

    let honesty_matches = inputs.claimed_honesty_scope == honesty.scope;
    if !honesty_matches {
        reasons.insert("HONESTY_SCOPE_MISMATCH");
    }
    if !chain_is_ordered(&inputs.hash_chain)
        || !inputs
            .hash_chain
            .stages()
            .iter()
            .all(|id| is_valid_content_id(id.as_str()))
    {
        return Err(GateError::Model(ModelError::InvalidStructure("hashChain")));
    }

    let survivors = normalize_survivors(inputs.survivors);
    inputs.mutation.validate()?;
    for survivor in &survivors {
        survivor.validate()?;
    }
    let unreviewed_touched = survivors.iter().any(|survivor| {
        survivor.touched_function
            && !survivor.reviewed
            && survivor.classification == SurvivorClass::Unreviewed
    });
    let weak = inputs.mutation.kill_rate < MINIMUM_KILL_RATE || unreviewed_touched;
    if weak {
        reasons.insert("WEAK_MUTATION_LOCK");
    }

    let parity = if !honesty_matches {
        ParityVerdict::Tampered
    } else {
        fail_closed_parity(
            inputs.parity_verdict,
            inputs.mutation.kill_rate,
            unreviewed_touched,
        )
    };
    if is_non_overridable(parity) {
        reasons.insert("NON_OVERRIDABLE_PARITY");
    }
    let override_refused = controls.requests_override();
    if override_refused {
        reasons.insert("OVERRIDE_REFUSED");
    }
    reasons.insert(mapping_reason_code(
        inputs.coupling_accepted,
        parity,
        inputs.perf_verdict,
    ));

    let verdict = total_mapping(inputs.coupling_accepted, parity, inputs.perf_verdict);
    let confidence = if verdict == GateVerdict::Inconclusive {
        Confidence::Unknown
    } else {
        Confidence::High
    };
    let placeholder = ContentId::new(format!("sha256:{}", "0".repeat(64)))
        .map_err(|_| ModelError::InvalidContentId)?;
    let mut result = GateResult::new(
        placeholder,
        confidence,
        inputs.coupling_accepted,
        parity,
        inputs.perf_verdict,
        inputs.hash_chain,
        reasons.into_iter().map(str::to_owned).collect(),
        honesty,
        normalize_unverified(inputs.unverified),
    );
    result.content_id = result.compute_content_id()?;
    result.validate()?;

    let evidence = GateEvidence::new(
        result,
        inputs.mutation,
        survivors,
        normalize_holdout_cases(inputs.holdout_cases),
    )?;
    Ok(GateEvaluation {
        result: evidence.result.clone(),
        evidence,
        override_refused,
    })
}

fn normalize_holdout_cases(mut cases: Vec<HoldoutCaseDigest>) -> Vec<HoldoutCaseDigest> {
    cases.sort_by(|left, right| left.case_id.cmp(&right.case_id));
    cases.dedup_by(|left, right| left.case_id == right.case_id);
    cases
}

/// Attach only content IDs from a successful atomic holdout opening.
pub fn evaluate_with_holdouts(
    mut inputs: GateInputs,
    controls: &GateControls,
    opening: &AtomicHoldoutOpening,
) -> Result<GateEvaluation, GateError> {
    inputs.holdout_cases = opening.cases().to_vec();
    evaluate(inputs, controls)
}

/// No gate result is released unless the global promotion lock is acquired.
/// Contention fails closed; the guard lives until evaluation completes.
pub fn evaluate_under_lock(
    inputs: GateInputs,
    controls: &GateControls,
    lock: &GlobalPromotionLock,
) -> Result<GateEvaluation, GateError> {
    let _guard: PromotionGuard<'_> = lock.try_lock()?;
    evaluate(inputs, controls)
}

/// Verdict/status/exit-code consistency is checked on every released result.
pub fn assert_result_consistency(evaluation: &GateEvaluation) -> Result<(), GateError> {
    let result = &evaluation.result;
    result.validate()?;
    let expected = total_mapping(
        result.coupling_accepted,
        result.parity_verdict,
        result.perf_verdict,
    );
    if result.verdict != expected
        || result.status != crate::contracts::status::gate_status(expected)
    {
        return Err(GateError::Model(ModelError::InvalidStructure(
            "gate mapping",
        )));
    }
    if result.exit_code != result.verdict.exit_code() {
        return Err(GateError::Model(ModelError::InvalidStructure("exitCode")));
    }
    evaluation.evidence.validate()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::honesty::parity_scope;
    use crate::contracts::status::TopLevelStatus;
    use crate::model::jcs::content_id_of;

    fn id(byte: u8) -> ContentId {
        ContentId::new(format!("sha256:{}", byte.to_string().repeat(64))).expect("content id")
    }

    fn chain() -> HashChain {
        HashChain {
            graph: id(1),
            plan: id(2),
            lock: id(3),
            baseline: id(4),
            proof: id(5),
        }
    }

    fn mutation(kill_rate: f64) -> MutationSummary {
        MutationSummary {
            total: 10,
            killed: 10,
            survived: 0,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate,
        }
    }

    fn inputs() -> GateInputs {
        GateInputs {
            coupling_accepted: true,
            parity_verdict: ParityVerdict::Parity,
            perf_verdict: PerfVerdict::Unchanged,
            hash_chain: chain(),
            claimed_honesty_scope: parity_scope(12).expect("scope"),
            recorded_cases: 12,
            recorded_workloads: 4,
            unverified: Vec::new(),
            mutation: mutation(1.0),
            survivors: Vec::new(),
            holdout_cases: Vec::new(),
        }
    }

    #[test]
    fn pass_mapping_and_canonical_ids() {
        let evaluation = evaluate(inputs(), &GateControls::default()).expect("evaluate");
        assert_eq!(evaluation.result.verdict, GateVerdict::Pass);
        assert_eq!(evaluation.result.status, TopLevelStatus::Decoupled);
        assert_eq!(evaluation.result.exit_code, 0);
        assert_eq!(evaluation.result.layer.as_str(), "gate");
        assert!(evaluation.result.content_id_is_valid());
        assert!(evaluation.evidence.content_id_is_valid());
        assert!(assert_result_consistency(&evaluation).is_ok());
        let hash = content_id_of(&evaluation.result).expect("hash");
        assert_ne!(hash, evaluation.result.content_id);
    }

    #[test]
    fn overrides_are_refused_not_honored() {
        let controls = GateControls {
            force_pass: true,
            approval_token_present: true,
            environment_override: true,
        };
        let mut tainted = inputs();
        tainted.parity_verdict = ParityVerdict::Tampered;
        let evaluation = evaluate(tainted, &controls).expect("evaluate");
        assert_eq!(evaluation.result.verdict, GateVerdict::FailParity);
        assert_eq!(evaluation.result.exit_code, 4);
        assert!(evaluation.override_refused);
        assert!(
            evaluation
                .result
                .reason_codes
                .contains(&"OVERRIDE_REFUSED".to_owned())
        );
        assert!(
            evaluation
                .result
                .reason_codes
                .contains(&"NON_OVERRIDABLE_PARITY".to_owned())
        );

        let mut weak = inputs();
        weak.survivors.push(Survivor {
            mutation_id: "m-1".to_owned(),
            function_id: "f-1".to_owned(),
            touched_function: true,
            reviewed: false,
            classification: SurvivorClass::Unreviewed,
        });
        let evaluation = evaluate(weak, &controls).expect("evaluate");
        assert_eq!(evaluation.result.parity_verdict, ParityVerdict::WeakLock);
        assert_eq!(evaluation.result.verdict, GateVerdict::FailParity);
        assert_eq!(evaluation.result.exit_code, 4);
    }

    #[test]
    fn coupling_failure_has_first_precedence() {
        let mut tampered = inputs();
        tampered.coupling_accepted = false;
        tampered.parity_verdict = ParityVerdict::Tampered;
        tampered.perf_verdict = PerfVerdict::Regressed;
        let evaluation = evaluate(tampered, &GateControls::default()).expect("evaluate");
        assert_eq!(evaluation.result.verdict, GateVerdict::FailCoupling);
        assert_eq!(evaluation.result.status, TopLevelStatus::StructureFailed);
        assert_eq!(evaluation.result.exit_code, 9);
    }

    #[test]
    fn performance_verdicts_map_exactly() {
        let mut regressed = inputs();
        regressed.perf_verdict = PerfVerdict::Regressed;
        assert_eq!(
            evaluate(regressed, &GateControls::default())
                .expect("evaluate")
                .result
                .verdict,
            GateVerdict::FailPerf
        );
        let mut inconclusive = inputs();
        inconclusive.perf_verdict = PerfVerdict::Inconclusive;
        let evaluation = evaluate(inconclusive, &GateControls::default()).expect("evaluate");
        assert_eq!(evaluation.result.verdict, GateVerdict::Inconclusive);
        assert_eq!(evaluation.result.exit_code, 8);
        assert_eq!(evaluation.result.confidence, Confidence::Unknown);
    }

    #[test]
    fn dishonest_scope_and_chain_tampering_force_parity_failure() {
        let mut tampered = inputs();
        tampered.claimed_honesty_scope = "same on 99 recorded cases, not globally".to_owned();
        let evaluation = evaluate(tampered, &GateControls::default()).expect("evaluate");
        assert_eq!(evaluation.result.parity_verdict, ParityVerdict::Tampered);
        assert_eq!(evaluation.result.verdict, GateVerdict::FailParity);

        let mut broken_chain = inputs();
        broken_chain.hash_chain.proof = broken_chain.hash_chain.graph.clone();
        assert!(evaluate(broken_chain, &GateControls::default()).is_err());
    }

    #[test]
    fn mutation_evidence_is_included_and_weak_lock_is_fail_closed() {
        let mut weak = inputs();
        weak.mutation = mutation(0.85);
        let evaluation = evaluate(weak, &GateControls::default()).expect("evaluate");
        assert_eq!(evaluation.evidence.mutation.kill_rate, 0.85);
        assert_eq!(evaluation.result.parity_verdict, ParityVerdict::WeakLock);
        assert_eq!(evaluation.result.verdict, GateVerdict::FailParity);

        let mut invalid = inputs();
        invalid.mutation.total = 1;
        assert!(evaluate(invalid, &GateControls::default()).is_err());
    }

    #[test]
    fn zero_recorded_counts_fail_closed() {
        let mut invalid = inputs();
        invalid.recorded_cases = 0;
        assert!(evaluate(invalid, &GateControls::default()).is_err());
    }

    #[test]
    fn holdout_digests_attach_without_holdout_bytes() {
        let cases = (1..=12)
            .map(|number| HoldoutCaseDigest {
                case_id: format!("{number:02}"),
                input_content_id: id(6),
                expected_trace_content_id: id(7),
            })
            .collect();
        let opening = AtomicHoldoutOpening::from_digests(cases, "a".repeat(64)).expect("opening");
        let evaluation =
            evaluate_with_holdouts(inputs(), &GateControls::default(), &opening).expect("evaluate");
        assert_eq!(evaluation.evidence.holdout_cases.len(), 12);
        assert_eq!(evaluation.evidence.holdout_cases[0].case_id, "01");
    }

    #[test]
    fn consistency_check_rejects_altered_result_and_evidence() {
        let mut evaluation = evaluate(inputs(), &GateControls::default()).expect("evaluate");
        evaluation.result.exit_code = 9;
        assert!(assert_result_consistency(&evaluation).is_err());
        let mut evaluation = evaluate(inputs(), &GateControls::default()).expect("evaluate");
        evaluation.evidence.content_id = id(0);
        assert!(assert_result_consistency(&evaluation).is_err());
        assert_eq!(
            GateError::from(SecurityError::ToolHashMismatch),
            GateError::Model(ModelError::InvalidStructure("security"))
        );
    }

    #[test]
    fn promotion_lock_contention_fails_closed() {
        let lock = GlobalPromotionLock::new();
        let guard = lock.try_lock().expect("first lock");
        assert_eq!(
            evaluate_under_lock(inputs(), &GateControls::default(), &lock),
            Err(GateError::PromotionLockContention)
        );
        drop(guard);
        assert!(evaluate_under_lock(inputs(), &GateControls::default(), &lock).is_ok());
    }
}

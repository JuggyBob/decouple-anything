#![forbid(unsafe_code)]

//! Total, fail-closed parity evaluation with a single verdict precedence.
//!
//! Precedence: taint or containment failure -> `BLOCKED`; structural, honesty,
//! shim or integrity failure -> `TAMPERED`; predecessor mismatch -> `STALE`;
//! weak mutation lock -> `WEAK_LOCK`; observed difference -> `DIFF`; thin or
//! clipped evidence -> `INCONCLUSIVE`; otherwise `PARITY`.

use crate::contracts::envelope::Layer;
use crate::contracts::hash_chain::ContentId;
use crate::contracts::honesty::UnverifiedCase;
use crate::contracts::status::{Confidence, ParityVerdict, TopLevelStatus};
use crate::parity::child::ReplayTrace;
use crate::parity::error::ParityError;
use crate::parity::lock::ParityLock;
use crate::parity::mutation::strength_verdict;
use crate::parity::vocabulary::{
    confidence, exit_code, is_closed, top_level_status, verdict_str, verify_verdict_exit,
};

#[derive(Debug, Clone)]
pub struct ParityEvidence<'a> {
    pub lock: &'a ParityLock,
    pub observed: &'a [ReplayTrace],
    pub expected_previous: &'a ContentId,
    pub injection_signal_count: usize,
    pub containment_ok: bool,
    pub extra_unverified: Vec<UnverifiedCase>,
}

#[derive(Debug, Clone)]
pub struct ParityOutcome {
    pub layer: Layer,
    pub verdict: ParityVerdict,
    pub verdict_token: String,
    pub exit_code: i32,
    pub status: TopLevelStatus,
    pub confidence: Confidence,
    pub honesty: crate::contracts::honesty::HonestyScope,
    pub unverified: Vec<UnverifiedCase>,
    pub stable_case_count: u64,
}

impl ParityOutcome {
    /// Machine-check the envelope invariants before it is emitted anywhere.
    pub fn self_check(&self) -> Result<(), ParityError> {
        verify_verdict_exit(self.verdict, self.exit_code)?;
        if !is_closed(&self.verdict_token)
            || self.verdict_token != verdict_str(self.verdict)
            || self.status != top_level_status(self.verdict)
            || self.layer != Layer::Parity
        {
            return Err(ParityError::VerdictExitMismatch);
        }
        if !self.honesty.is_valid() {
            return Err(ParityError::Honesty {
                reason: "scope".to_owned(),
            });
        }
        Ok(())
    }
}

fn finish(
    lock: &ParityLock,
    verdict: ParityVerdict,
    extra: Vec<UnverifiedCase>,
) -> Result<ParityOutcome, ParityError> {
    let mut unverified = lock.unverified.clone();
    unverified.extend(extra);
    unverified.sort_by(|left, right| {
        left.case_id
            .cmp(&right.case_id)
            .then_with(|| left.reason.cmp(&right.reason))
    });
    unverified.dedup_by(|left, right| left.case_id == right.case_id && left.reason == right.reason);
    let outcome = ParityOutcome {
        layer: Layer::Parity,
        verdict,
        verdict_token: verdict_str(verdict).to_owned(),
        exit_code: exit_code(verdict),
        status: top_level_status(verdict),
        confidence: confidence(verdict),
        honesty: lock.honesty.clone(),
        unverified,
        stable_case_count: lock.stable_case_count(),
    };
    outcome.self_check()?;
    Ok(outcome)
}

/// Apply the closed precedence and return one envelope-ready outcome.
pub fn evaluate(evidence: ParityEvidence<'_>) -> Result<ParityOutcome, ParityError> {
    let lock = evidence.lock;
    if evidence.injection_signal_count > 0 {
        let _ = evidence.injection_signal_count;
        return finish(lock, ParityVerdict::Blocked, evidence.extra_unverified);
    }
    if !evidence.containment_ok {
        return finish(lock, ParityVerdict::Blocked, evidence.extra_unverified);
    }

    let stable = match lock.verify_structure() {
        Ok(count) => count,
        Err(verdict) => return finish(lock, verdict, evidence.extra_unverified),
    };
    if let Err(verdict) = lock.verify_chain(evidence.expected_previous) {
        return finish(lock, verdict, evidence.extra_unverified);
    }
    if let Err(verdict) = strength_verdict(&lock.mutation, &lock.survivors) {
        return finish(lock, verdict, evidence.extra_unverified);
    }

    if evidence.observed.len() != lock.cases.len() {
        return finish(lock, ParityVerdict::Inconclusive, evidence.extra_unverified);
    }
    if evidence.observed.iter().any(|trace| trace.truncated) {
        return finish(lock, ParityVerdict::Inconclusive, evidence.extra_unverified);
    }
    for (case, trace) in lock.cases.iter().zip(evidence.observed.iter()) {
        if case.stable_case_count_contribution != 1 || case.excluded {
            continue;
        }
        if case.expected_trace_content_id != case.observed_trace_content_id
            || trace.stdout_content_id != case.observed_trace_content_id
            || trace.stderr_content_id != case.observed_trace_content_id
        {
            return finish(lock, ParityVerdict::Diff, evidence.extra_unverified);
        }
    }
    if stable == 0 {
        return finish(lock, ParityVerdict::Inconclusive, evidence.extra_unverified);
    }
    finish(lock, ParityVerdict::Parity, evidence.extra_unverified)
}

/// Build the fail-closed `BLOCKED` outcome for a taint observation.
pub fn blocked_by_taint(lock: &ParityLock, count: usize) -> Result<ParityOutcome, ParityError> {
    if count == 0 {
        return Err(ParityError::Taint { count: 0 });
    }
    finish(lock, ParityVerdict::Blocked, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parity::honesty::build as build_honesty;
    use crate::parity::lock::content_id_for;
    use crate::parity::lock::{CaseRecord, Language, MutationSummary, Split};

    fn id(seed: u8) -> ContentId {
        content_id_for(&[seed; 32])
    }

    fn trace(seed: u8) -> ReplayTrace {
        ReplayTrace {
            stdout_content_id: id(seed),
            stderr_content_id: id(seed),
            exit_code: 0,
            redacted: false,
            truncated: false,
        }
    }

    fn lock() -> ParityLock {
        let case = CaseRecord {
            case_id: "13".to_owned(),
            split: Split::Train,
            language: Language::TypeScript,
            seed: 7,
            stable_case_count_contribution: 1,
            input_content_id: id(1),
            expected_trace_content_id: id(9),
            observed_trace_content_id: id(9),
            stable_replays: 2,
            excluded: false,
        };
        let mutation = MutationSummary {
            total: 10,
            killed: 10,
            survived: 0,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate: 1.0,
        };
        let mut value = ParityLock {
            contract_version: crate::contracts::CONTRACT_VERSION.to_owned(),
            content_id: id(2),
            graph_content_id: id(3),
            plan_content_id: id(4),
            previous_content_id: id(5),
            pre_call_inputs: Vec::new(),
            post_call_arg_state: Vec::new(),
            effects: Vec::new(),
            cases: vec![case],
            mutation,
            survivors: Vec::new(),
            integrity_checksum: String::new(),
            honesty: build_honesty(1, Vec::new()).expect("honesty"),
            unverified: Vec::new(),
        };
        value.integrity_checksum = value.compute_integrity().expect("integrity");
        value
    }

    fn evidence<'a>(value: &'a ParityLock, observed: &'a [ReplayTrace]) -> ParityEvidence<'a> {
        ParityEvidence {
            lock: value,
            observed,
            expected_previous: &value.previous_content_id,
            injection_signal_count: 0,
            containment_ok: true,
            extra_unverified: Vec::new(),
        }
    }

    #[test]
    fn parity_outcome_is_envelope_ready() {
        let value = lock();
        let observed = vec![trace(9)];
        let outcome = evaluate(evidence(&value, &observed)).expect("outcome");
        assert_eq!(outcome.verdict, ParityVerdict::Parity);
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(outcome.status, TopLevelStatus::Decoupled);
        assert_eq!(outcome.stable_case_count, 1);
        assert_eq!(
            outcome.honesty.scope.as_bytes(),
            b"same on 1 recorded cases, not globally"
        );
        assert!(outcome.self_check().is_ok());
    }

    #[test]
    fn taint_and_containment_block_before_any_comparison() {
        let value = lock();
        let observed = vec![trace(9)];
        let mut tainted = evidence(&value, &observed);
        tainted.injection_signal_count = 1;
        assert_eq!(
            evaluate(tainted).expect("outcome").verdict,
            ParityVerdict::Blocked
        );
        let mut contained = evidence(&value, &observed);
        contained.containment_ok = false;
        assert_eq!(
            evaluate(contained).expect("outcome").verdict,
            ParityVerdict::Blocked
        );
        assert!(blocked_by_taint(&value, 1).is_ok());
        assert!(blocked_by_taint(&value, 0).is_err());
    }

    #[test]
    fn stale_tampered_weak_and_diff_are_distinct() {
        let value = lock();
        let observed = vec![trace(9)];

        let mut stale = evidence(&value, &observed);
        stale.expected_previous = &value.graph_content_id;
        assert_eq!(
            evaluate(stale).expect("outcome").verdict,
            ParityVerdict::Stale
        );

        let mut tampered = value.clone();
        tampered.integrity_checksum = "0".repeat(64);
        assert_eq!(
            evaluate(evidence(&tampered, &observed))
                .expect("outcome")
                .verdict,
            ParityVerdict::Tampered
        );

        let mut weak = value.clone();
        weak.mutation.killed = 7;
        weak.mutation.survived = 3;
        weak.mutation.kill_rate = 0.7;
        weak.integrity_checksum = weak.compute_integrity().expect("integrity");
        assert_eq!(
            evaluate(evidence(&weak, &observed))
                .expect("outcome")
                .verdict,
            ParityVerdict::WeakLock
        );

        let different = vec![trace(8)];
        assert_eq!(
            evaluate(evidence(&value, &different))
                .expect("outcome")
                .verdict,
            ParityVerdict::Diff
        );
    }

    #[test]
    fn clipped_or_missing_observations_are_inconclusive() {
        let value = lock();
        let mut clipped = trace(9);
        clipped.truncated = true;
        let observed = vec![clipped];
        assert_eq!(
            evaluate(evidence(&value, &observed))
                .expect("outcome")
                .verdict,
            ParityVerdict::Inconclusive
        );
        assert_eq!(
            evaluate(evidence(&value, &[])).expect("outcome").verdict,
            ParityVerdict::Inconclusive
        );
    }
}

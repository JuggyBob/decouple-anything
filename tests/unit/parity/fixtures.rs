#![forbid(unsafe_code)]

//! Small, deterministic builders for canonical stage values. Every content ID
//! is a syntactically valid `sha256:` identifier; no holdout bytes are used.

use crate::contracts::hash_chain::{ContentId, HashChain};
use crate::contracts::honesty::{HonestyScope, PerfHonestyScope};
use crate::contracts::status::{Confidence, ParityVerdict, PerfVerdict};
use crate::contracts::Layer;
use crate::model::common::{EffectKind, Language, PerfMethod, Split, SurvivorClass};
use crate::model::gate::{GateHonesty, GateResult};
use crate::model::parity::{
    CaseRecord, Effect, MutationSummary, ParityLock, Survivor, ValueRecord,
};
use crate::model::perf::{
    Fingerprint, PerfReport, WorkloadReport, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND,
    UPPER_EQUIVALENCE_BOUND,
};

/// A valid `sha256:` content ID with `n` zero-padded into the hex digits.
pub fn cid(n: u8) -> ContentId {
    ContentId::new(format!("sha256:{n:064x}")).expect("builder content ID must be valid")
}

/// Five distinct stage identifiers for a canonical hash chain.
pub fn chain() -> HashChain {
    HashChain {
        graph: cid(1),
        plan: cid(2),
        lock: cid(3),
        baseline: cid(4),
        proof: cid(5),
    }
}

pub fn value(name: &str) -> ValueRecord {
    ValueRecord {
        name: name.to_owned(),
        content_id: cid(10),
        redacted: true,
    }
}

/// A train case with two stable replays and identical expected/observed traces.
pub fn case(case_id: &str, contribution: u8, excluded: bool) -> CaseRecord {
    CaseRecord {
        case_id: case_id.to_owned(),
        split: Split::Train,
        language: Language::TypeScript,
        seed: 7,
        stable_case_count_contribution: contribution,
        input_content_id: cid(20),
        expected_trace_content_id: cid(21),
        observed_trace_content_id: cid(21),
        stable_replays: 2,
        excluded,
    }
}

/// `killed` out of ten mutants are kills; the rest are ordinary survivors.
pub fn mutation(kill_rate: f64, killed: u64) -> MutationSummary {
    MutationSummary {
        total: 10,
        killed,
        survived: 10 - killed,
        timed_out: 0,
        not_viable: 0,
        equivalent: 0,
        kill_rate,
    }
}

/// A structurally valid lock with two stable cases and one excluded case.
pub fn lock() -> ParityLock {
    let mut result = ParityLock {
        contract_version: "v1.0.0".to_owned(),
        content_id: cid(99),
        graph_content_id: cid(1),
        plan_content_id: cid(2),
        previous_content_id: cid(3),
        pre_call_inputs: vec![value("arg")],
        post_call_arg_state: vec![value("result")],
        effects: vec![Effect {
            kind: EffectKind::ClockMasked,
            name: "now".to_owned(),
            content_id: cid(30),
        }],
        cases: vec![case("01", 1, false), case("02", 1, false), case("03", 0, true)],
        mutation: mutation(0.95, 9),
        survivors: Vec::new(),
        integrity_checksum: String::new(),
        honesty: HonestyScope::parity(2, Vec::new()).expect("two stable cases"),
        unverified: vec![crate::contracts::honesty::UnverifiedCase {
            case_id: "03".to_owned(),
            reason: "excluded by disclosed mask".to_owned(),
        }],
    };
    result.integrity_checksum = result
        .compute_integrity_checksum()
        .expect("checksum over canonical JSON");
    result
}

pub fn gate() -> GateResult {
    GateResult::new(
        cid(99),
        Confidence::High,
        true,
        ParityVerdict::Parity,
        PerfVerdict::Unchanged,
        chain(),
        vec!["PARITY_OK".to_owned()],
        GateHonesty::new(2, 3).expect("valid gate honesty"),
        Vec::new(),
    )
}

pub fn fingerprint() -> Fingerprint {
    Fingerprint {
        workload: cid(40),
        binary: cid(41),
        environment: cid(42),
        toolchain: cid(43),
        os: cid(44),
        cpu: cid(45),
    }
}

pub fn workload(workload_id: &str) -> WorkloadReport {
    WorkloadReport {
        workload_id: workload_id.to_owned(),
        paired_log_ratios: vec![0.0; 10],
        mean_log_ratio: 0.0,
        difference_p_value: 0.9,
        tost_lower_p_value: 0.01,
        tost_upper_p_value: 0.01,
        ci95_lower: -0.02,
        ci95_upper: 0.02,
        cv: 0.01,
        holm_adjusted_alpha: 0.05,
        bootstrap_seed: 11,
        method: PerfMethod::PairedTostBlockBootstrap,
        fingerprint_drift: false,
        reason_codes: Vec::new(),
    }
}

pub fn perf_report() -> PerfReport {
    PerfReport {
        contract_version: "v1.0.0".to_owned(),
        content_id: cid(99),
        baseline_content_id: cid(1),
        previous_content_id: cid(2),
        layer: Layer::Perf,
        verdict: PerfVerdict::Unchanged,
        exit_code: PerfVerdict::Unchanged.exit_code(),
        candidate_fingerprint: fingerprint(),
        alpha: 0.05,
        holm_across_workloads: true,
        lower_equivalence_bound: LOWER_EQUIVALENCE_BOUND,
        upper_equivalence_bound: UPPER_EQUIVALENCE_BOUND,
        hard_upper_ci_cap: HARD_UPPER_CI_CAP,
        workloads: vec![workload("alpha")],
        reason_codes: Vec::new(),
        honesty: PerfHonestyScope::new(1).expect("one recorded workload"),
        unverified: Vec::new(),
    }
}

/// A survivor that never triggers `WEAK_LOCK`: reviewed or not in a touched
/// function, and never classified `unreviewed`.
pub fn reviewed_survivor() -> Survivor {
    Survivor {
        mutation_id: "m-1".to_owned(),
        function_id: "f-1".to_owned(),
        touched_function: true,
        reviewed: true,
        classification: SurvivorClass::Equivalent,
    }
}

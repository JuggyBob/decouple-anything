#![forbid(unsafe_code)]

//! Real engine-level proof of the parity -> perf -> gate verdict chain on
//! fixture-derived content IDs. No holdout bytes are read and no target code
//! is executed: only hashed selectors and tool-owned traces are supplied.

use crate::contracts::hash_chain::{ContentId, HashChain};
use crate::contracts::honesty::parity_scope;
use crate::contracts::status::{GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus};
use crate::gate::result::assert_result_consistency;
use crate::gate::{GateControls, GateInputs, evaluate as gate_evaluate};
use crate::model::parity::MutationSummary as GateMutationSummary;
use crate::parity::honesty::build as build_honesty;
use crate::parity::{
    CaseRecord, Language, MutationSummary, ParityEvidence, ParityLock, ReplayTrace, Split,
    content_id_for, evaluate as parity_evaluate,
};

use super::{FIXTURES, expected_exit};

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

fn lock_for(language: Language, selector: &str) -> ParityLock {
    let case = CaseRecord {
        case_id: "01".to_owned(),
        split: Split::Train,
        language,
        seed: 7,
        stable_case_count_contribution: 1,
        input_content_id: content_id_for(selector.as_bytes()),
        expected_trace_content_id: id(9),
        observed_trace_content_id: id(9),
        stable_replays: 2,
        excluded: false,
    };
    let mut value = ParityLock {
        contract_version: "v1.0.0".to_owned(),
        content_id: id(2),
        graph_content_id: id(3),
        plan_content_id: id(4),
        previous_content_id: id(5),
        pre_call_inputs: Vec::new(),
        post_call_arg_state: Vec::new(),
        effects: Vec::new(),
        cases: vec![case],
        mutation: MutationSummary {
            total: 10,
            killed: 10,
            survived: 0,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate: 1.0,
        },
        survivors: Vec::new(),
        integrity_checksum: String::new(),
        honesty: build_honesty(1, Vec::new()).expect("honesty"),
        unverified: Vec::new(),
    };
    value.integrity_checksum = value.compute_integrity().expect("integrity");
    value
}

fn evidence<'a>(lock: &'a ParityLock, observed: &'a [ReplayTrace]) -> ParityEvidence<'a> {
    ParityEvidence {
        lock,
        observed,
        expected_previous: &lock.previous_content_id,
        injection_signal_count: 0,
        containment_ok: true,
        extra_unverified: Vec::new(),
    }
}

fn gate_inputs(parity: ParityVerdict, perf: PerfVerdict) -> GateInputs {
    GateInputs {
        coupling_accepted: true,
        parity_verdict: parity,
        perf_verdict: perf,
        hash_chain: HashChain {
            graph: id(1),
            plan: id(2),
            lock: id(3),
            baseline: id(4),
            proof: id(5),
        },
        claimed_honesty_scope: parity_scope(1).expect("scope"),
        recorded_cases: 1,
        recorded_workloads: 1,
        unverified: Vec::new(),
        mutation: GateMutationSummary {
            total: 10,
            killed: 10,
            survived: 0,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate: 1.0,
        },
        survivors: Vec::new(),
        holdout_cases: Vec::new(),
    }
}

#[test]
fn parity_then_gate_reaches_deoupled_for_each_fixture() {
    let languages = [Language::TypeScript, Language::JavaScript, Language::Python];
    for ((name, root), language) in FIXTURES.iter().zip(languages) {
        let lock = lock_for(language, root);
        let observed = vec![trace(9)];
        let parity = parity_evaluate(evidence(&lock, &observed)).expect("parity outcome");
        parity.self_check().expect("parity self-check");
        assert_eq!(parity.verdict, ParityVerdict::Parity, "{name}");
        assert_eq!(parity.exit_code, expected_exit("parity", "PARITY"), "{name}");
        assert_eq!(parity.status, TopLevelStatus::Decoupled, "{name}");
        assert_eq!(
            parity.honesty.scope.as_bytes(),
            b"same on 1 recorded cases, not globally"
        );

        let evaluation =
            gate_evaluate(gate_inputs(parity.verdict, PerfVerdict::Unchanged), &GateControls::default())
                .expect("gate evaluation");
        assert_eq!(evaluation.result.verdict, GateVerdict::Pass, "{name}");
        assert_eq!(evaluation.result.status, TopLevelStatus::Decoupled, "{name}");
        assert_eq!(evaluation.result.exit_code, expected_exit("gate", "PASS"), "{name}");
        assert!(!evaluation.override_refused, "{name}");
        assert!(assert_result_consistency(&evaluation).is_ok(), "{name}");
    }
}

#[test]
fn parity_verdict_exits_are_seven_way_disjoint() {
    let lock = lock_for(Language::TypeScript, FIXTURES[0].1);
    let observed = vec![trace(9)];
    let different = vec![trace(8)];
    let mut clipped = vec![trace(9)];
    clipped[0].truncated = true;

    let mut tainted = evidence(&lock, &observed);
    tainted.injection_signal_count = 1;
    let mut stale = evidence(&lock, &observed);
    stale.expected_previous = &lock.graph_content_id;
    let mut tampered_lock = lock.clone();
    tampered_lock.integrity_checksum = "0".repeat(64);
    let mut weak_lock = lock.clone();
    weak_lock.mutation.killed = 7;
    weak_lock.mutation.survived = 3;
    weak_lock.mutation.kill_rate = 0.7;
    weak_lock.integrity_checksum = weak_lock.compute_integrity().expect("integrity");

    let cases = [
        ("PARITY", parity_evaluate(evidence(&lock, &observed)).unwrap()),
        ("DIFF", parity_evaluate(evidence(&lock, &different)).unwrap()),
        ("INCONCLUSIVE", parity_evaluate(evidence(&lock, &clipped)).unwrap()),
        ("STALE", parity_evaluate(stale).unwrap()),
        ("TAMPERED", parity_evaluate(evidence(&tampered_lock, &observed)).unwrap()),
        ("WEAK_LOCK", parity_evaluate(evidence(&weak_lock, &observed)).unwrap()),
        ("BLOCKED", parity_evaluate(tainted).unwrap()),
    ];
    let mut exits = Vec::new();
    for (token, outcome) in cases {
        assert_eq!(outcome.verdict_token, token);
        let expected = expected_exit("parity", token);
        assert_eq!(outcome.exit_code, expected, "{token}");
        outcome.self_check().expect("self-check");
        exits.push(outcome.exit_code);
    }
    assert_eq!(exits, vec![0, 1, 2, 3, 4, 5, 6]);
}

#[test]
fn gate_mapping_is_total_fail_closed_and_tokens_cannot_override() {
    let controls = GateControls {
        force_pass: true,
        approval_token_present: true,
        environment_override: true,
    };
    let mut tampered = gate_inputs(ParityVerdict::Tampered, PerfVerdict::Unchanged);
    tampered.claimed_honesty_scope = "same on 99 recorded cases, not globally".to_owned();
    let fail_parity = gate_evaluate(tampered, &controls).expect("evaluation");
    assert_eq!(fail_parity.result.verdict, GateVerdict::FailParity);
    assert_eq!(fail_parity.result.exit_code, expected_exit("gate", "FAIL_PARITY"));
    assert!(fail_parity.override_refused);

    let regressed = gate_evaluate(
        gate_inputs(ParityVerdict::Parity, PerfVerdict::Regressed),
        &controls,
    )
    .expect("evaluation");
    assert_eq!(regressed.result.verdict, GateVerdict::FailPerf);
    assert_eq!(regressed.result.exit_code, expected_exit("gate", "FAIL_PERF"));

    let mut coupling_failed = gate_inputs(ParityVerdict::Tampered, PerfVerdict::Regressed);
    coupling_failed.coupling_accepted = false;
    let structure = gate_evaluate(coupling_failed, &controls).expect("evaluation");
    assert_eq!(structure.result.verdict, GateVerdict::FailCoupling);
    assert_eq!(structure.result.exit_code, expected_exit("gate", "FAIL_COUPLING"));

    let inconclusive = gate_evaluate(
        gate_inputs(ParityVerdict::Parity, PerfVerdict::Inconclusive),
        &controls,
    )
    .expect("evaluation");
    assert_eq!(inconclusive.result.verdict, GateVerdict::Inconclusive);
    assert_eq!(inconclusive.result.exit_code, expected_exit("gate", "INCONCLUSIVE"));

    let pass = gate_evaluate(
        gate_inputs(ParityVerdict::Parity, PerfVerdict::Unchanged),
        &controls,
    )
    .expect("evaluation");
    assert_eq!(pass.result.verdict, GateVerdict::Pass);
    assert_eq!(pass.result.exit_code, expected_exit("gate", "PASS"));
    assert!(assert_result_consistency(&pass).is_ok());
}

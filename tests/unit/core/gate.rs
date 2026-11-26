#![forbid(unsafe_code)]

//! GateResult derives its verdict, status and exit code from the frozen total
//! mapping. No field may disagree with that mapping.

use crate::contracts::hash_chain::HashChain;
use crate::contracts::status::{
    Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus, gate_status, gate_verdict,
};
use crate::model::error::ModelError;
use crate::model::gate::{GateHonesty, GateResult};

fn chain() -> HashChain {
    HashChain {
        graph: crate::contracts::hash_chain::ContentId::new(super::cid_a()).unwrap(),
        plan: crate::contracts::hash_chain::ContentId::new(super::cid_b()).unwrap(),
        lock: crate::contracts::hash_chain::ContentId::new(super::cid_c()).unwrap(),
        baseline: crate::contracts::hash_chain::ContentId::new(super::cid_d()).unwrap(),
        proof: crate::contracts::hash_chain::ContentId::new(super::cid(0x55)).unwrap(),
    }
}

fn result(
    coupling: bool,
    parity: ParityVerdict,
    perf: PerfVerdict,
) -> GateResult {
    GateResult::new(
        crate::contracts::hash_chain::ContentId::new(super::cid(0x66)).unwrap(),
        Confidence::High,
        coupling,
        parity,
        perf,
        chain(),
        vec!["GATE_OK".to_owned()],
        GateHonesty::new(12, 20).expect("honesty"),
        vec![],
    )
}

#[test]
fn gate_result_derives_verdict_status_and_exit_for_every_combination() {
    for coupling in [true, false] {
        for parity in [
            ParityVerdict::Parity,
            ParityVerdict::Diff,
            ParityVerdict::Inconclusive,
            ParityVerdict::Stale,
            ParityVerdict::Tampered,
            ParityVerdict::WeakLock,
            ParityVerdict::Blocked,
        ] {
            for perf in [
                PerfVerdict::Improved,
                PerfVerdict::Unchanged,
                PerfVerdict::Regressed,
                PerfVerdict::Inconclusive,
            ] {
                let gate = result(coupling, parity, perf);
                let expected = gate_verdict(coupling, parity, perf);
                assert_eq!(gate.verdict, expected);
                assert_eq!(gate.status, gate_status(expected));
                assert_eq!(gate.exit_code, expected.exit_code());
                assert_eq!(gate.layer, crate::contracts::envelope::Layer::Gate);
                assert_eq!(gate.contract_version, "v1.0.0");
                assert_eq!(gate.validate(), Ok(()));
            }
        }
    }
}

#[test]
fn tampered_gate_fields_are_rejected() {
    let clean = result(true, ParityVerdict::Parity, PerfVerdict::Unchanged);
    assert_eq!(clean.verdict, GateVerdict::Pass);
    assert_eq!(clean.status, TopLevelStatus::Decoupled);
    assert_eq!(clean.exit_code, 0);

    let mut wrong_exit = clean.clone();
    wrong_exit.exit_code = 4;
    assert_eq!(wrong_exit.validate(), Err(ModelError::InvalidStructure("exitCode")));

    let mut bad_reason = clean.clone();
    bad_reason.reason_codes = vec!["lowercase".to_owned()];
    assert_eq!(
        bad_reason.validate(),
        Err(ModelError::InvalidStructure("reasonCodes"))
    );

    let mut bad_unverified = clean.clone();
    bad_unverified.unverified = vec![
        crate::contracts::honesty::UnverifiedCase {
            case_id: "13".to_owned(),
            reason: "z".to_owned(),
        },
        crate::contracts::honesty::UnverifiedCase {
            case_id: "01".to_owned(),
            reason: "a".to_owned(),
        },
    ];
    assert_eq!(
        bad_unverified.validate(),
        Err(ModelError::InvalidStructure("unverified x-ordering"))
    );

    let mut duplicate_chain = clean.clone();
    let repeated = chain().graph;
    duplicate_chain.hash_chain.lock = repeated;
    assert_eq!(
        duplicate_chain.validate(),
        Err(ModelError::InvalidStructure("hashChain duplicate stages"))
    );
}

#[test]
fn gate_content_id_is_computed_without_self() {
    let mut gate = result(true, ParityVerdict::Parity, PerfVerdict::Improved);
    assert!(!gate.content_id_is_valid());
    gate.content_id = gate.compute_content_id().expect("content id");
    assert!(gate.content_id_is_valid());
    // Changing a semantic field invalidates the recorded id.
    gate.confidence = Confidence::Low;
    assert!(!gate.content_id_is_valid());
}

#[test]
fn gate_honesty_rejects_zero_counts_and_bad_scope() {
    assert_eq!(
        GateHonesty::new(0, 1),
        Err(ModelError::Honesty("counts must be at least one".into()))
    );
    assert_eq!(
        GateHonesty::new(1, 0),
        Err(ModelError::Honesty("counts must be at least one".into()))
    );
    let honesty = GateHonesty::new(4, 6).expect("honesty");
    assert_eq!(honesty.scope, "same on 4 recorded cases, not globally");
    assert_eq!(honesty.recorded_cases, 4);
    assert_eq!(honesty.recorded_workloads, 6);
    assert!(honesty.is_valid());
    let mut bad = honesty.clone();
    bad.scope = "same on 4 recorded workloads on this machine, not globally".to_owned();
    assert!(!bad.is_valid());
}

#[test]
fn gate_result_rejects_unknown_json_fields() {
    let gate = result(true, ParityVerdict::Parity, PerfVerdict::Unchanged);
    let value = serde_json::to_value(&gate).expect("serialize gate");
    assert!(serde_json::from_value::<GateResult>(value.clone()).is_ok());
    let mut unknown = value;
    unknown["approvalToken"] = serde_json::json!("forged");
    assert!(serde_json::from_value::<GateResult>(unknown).is_err());
}

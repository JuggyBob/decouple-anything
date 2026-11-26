#![forbid(unsafe_code)]

//! Independent byte-equality checks of honesty scope against recorded count N
//! and the published `unverified` list. No holdout bytes are inspected.

use crate::contracts::hash_chain::{ContentId, HashChain};
use crate::contracts::honesty::{
    HonestyScope, UnverifiedCase, parity_scope, parity_scope_is_valid,
};
use crate::contracts::status::{Confidence, ParityVerdict, PerfVerdict};
use crate::model::GateResult;
use crate::model::gate::GateHonesty;

fn cid(byte: u8) -> ContentId {
    ContentId::new(format!("sha256:{}", byte.to_string().repeat(64))).expect("content id")
}

fn chain() -> HashChain {
    HashChain {
        graph: cid(1),
        plan: cid(2),
        lock: cid(3),
        baseline: cid(4),
        proof: cid(5),
    }
}

#[test]
fn parity_scope_is_byte_exact_for_every_recorded_count() {
    for n in [1_u64, 4, 12, 20, 37] {
        let expected = format!("same on {n} recorded cases, not globally");
        let scope = parity_scope(n).expect("scope");
        assert_eq!(
            scope.as_bytes(),
            expected.as_bytes(),
            "scope bytes for N={n}"
        );
        assert!(parity_scope_is_valid(&scope, n));
    }
    assert!(parity_scope(0).is_err());
}

#[test]
fn honesty_scope_matches_recorded_count_and_altered_count_is_tampered() {
    let n = 12_u64;
    let unverified = vec![UnverifiedCase {
        case_id: "07".to_owned(),
        reason: "unstable replay".to_owned(),
    }];
    let scope = HonestyScope::parity(n, unverified.clone()).expect("honesty scope");
    assert_eq!(
        scope.scope.as_bytes(),
        b"same on 12 recorded cases, not globally"
    );
    assert_eq!(scope.recorded_cases, n);
    assert!(scope.is_valid());

    // Leading-zero and wording drift fail closed.
    assert!(!parity_scope_is_valid(
        "same on 012 recorded cases, not globally",
        12
    ));
    assert!(!parity_scope_is_valid(
        "same on 12 recorded cases, not global",
        12
    ));

    let mut altered = scope;
    altered.scope.push('!');
    assert!(!altered.is_valid());

    let mut wrong_count = HonestyScope::parity(11, unverified).expect("honesty scope");
    assert!(wrong_count.is_valid());
    wrong_count.recorded_cases = 12;
    assert!(!wrong_count.is_valid());
}

#[test]
fn gate_result_carries_byte_equal_scope_and_published_unverified() {
    let recorded = 12_u64;
    let workloads = 4_u64;
    let honesty = GateHonesty::new(recorded, workloads).expect("gate honesty");
    assert_eq!(
        honesty.scope.as_bytes(),
        b"same on 12 recorded cases, not globally"
    );
    assert!(honesty.is_valid());

    // Excluded cases are published, never folded into N. Sorted by case id.
    let unverified = vec![
        UnverifiedCase {
            case_id: "02".to_owned(),
            reason: "truncated trace".to_owned(),
        },
        UnverifiedCase {
            case_id: "09".to_owned(),
            reason: "unstable replay".to_owned(),
        },
    ];
    let result = GateResult::new(
        cid(0),
        Confidence::High,
        true,
        ParityVerdict::Parity,
        PerfVerdict::Unchanged,
        chain(),
        vec!["GATE_PASS".to_owned()],
        honesty,
        unverified.clone(),
    );
    assert_eq!(
        result.honesty.scope.as_bytes(),
        format!("same on {recorded} recorded cases, not globally").as_bytes()
    );
    assert_eq!(result.honesty.recorded_cases, recorded);
    assert_eq!(result.honesty.recorded_workloads, workloads);
    assert_eq!(result.unverified, unverified);
    assert!(result.validate().is_ok());
}

#[test]
fn gate_honesty_rejects_wrong_scope_and_zero_counts() {
    let mut honesty = GateHonesty::new(12, 4).expect("gate honesty");
    honesty.scope = "same on 11 recorded cases, not globally".to_owned();
    assert!(!honesty.is_valid());
    assert!(GateHonesty::new(0, 4).is_err());
    assert!(GateHonesty::new(12, 0).is_err());
}

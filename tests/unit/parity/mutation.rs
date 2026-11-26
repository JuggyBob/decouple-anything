#![forbid(unsafe_code)]

//! Mutation accounting, the 0.90 kill-rate lock boundary, survivor
//! classification and `STALE` / `BLOCKED` fail-closed handling.

use crate::contracts::status::{GateVerdict, ParityVerdict, PerfVerdict, gate_verdict};
use crate::model::common::SurvivorClass;
use crate::model::error::ModelError;
use crate::model::parity::{MINIMUM_KILL_RATE, MutationSummary, Survivor};

use super::fixtures;

#[test]
fn accounted_sums_all_five_disjoint_classes() {
    let summary = MutationSummary {
        total: 10,
        killed: 3,
        survived: 2,
        timed_out: 1,
        not_viable: 2,
        equivalent: 2,
        kill_rate: 0.3,
    };
    assert_eq!(summary.accounted(), 10);
    assert!(summary.validate().is_ok());
}

#[test]
fn accounted_may_be_less_than_total_but_never_more() {
    let mut summary = MutationSummary {
        total: 10,
        killed: 2,
        survived: 1,
        timed_out: 0,
        not_viable: 0,
        equivalent: 0,
        kill_rate: 0.2,
    };
    assert_eq!(summary.accounted(), 3);
    assert!(summary.validate().is_ok());
    summary.killed = 6;
    summary.survived = 6;
    assert_eq!(summary.accounted(), 12);
    assert!(matches!(
        summary.validate(),
        Err(ModelError::InvalidStructure("mutation totals"))
    ));
}

#[test]
fn kill_rate_must_be_finite_in_the_unit_interval() {
    let mut summary = fixtures::mutation(0.5, 5);
    assert!(summary.validate().is_ok());
    for invalid in [-0.1_f64, 1.1, f64::NAN, f64::INFINITY] {
        summary.kill_rate = invalid;
        assert!(summary.validate().is_err(), "invalid kill rate {invalid}");
    }
}

#[test]
fn minimum_kill_rate_is_exactly_ninety_percent() {
    assert_eq!(MINIMUM_KILL_RATE, 0.9);
}

#[test]
fn kill_rate_at_the_boundary_is_not_weak() {
    let lock = fixtures::lock();
    assert!(!lock.is_weak_lock());
    assert_eq!(lock.mutation.kill_rate, 0.95);

    let mut boundary = lock;
    boundary.mutation = fixtures::mutation(0.9, 9);
    assert!(
        !boundary.is_weak_lock(),
        "kill rate equal to 0.90 is not below the threshold"
    );
}

#[test]
fn kill_rate_below_the_boundary_is_weak_lock() {
    let mut lock = fixtures::lock();
    lock.mutation = fixtures::mutation(0.8999, 9);
    assert!(lock.is_weak_lock());
}

#[test]
fn equivalent_is_never_counted_as_a_kill() {
    let mut lock = fixtures::lock();
    lock.mutation = MutationSummary {
        total: 10,
        killed: 8,
        survived: 0,
        timed_out: 0,
        not_viable: 0,
        equivalent: 2,
        kill_rate: 0.8,
    };
    assert_eq!(lock.mutation.accounted(), 10);
    assert!(lock.is_weak_lock(), "8/10 = 0.80; equivalent is not a kill");
    assert!(lock.mutation.validate().is_ok());
}

#[test]
fn unreviewed_survivor_in_a_touched_function_is_weak() {
    let mut lock = fixtures::lock();
    lock.survivors.push(Survivor {
        mutation_id: "m-1".to_owned(),
        function_id: "touched".to_owned(),
        touched_function: true,
        reviewed: false,
        classification: SurvivorClass::Unreviewed,
    });
    assert!(lock.is_weak_lock(), "kill rate is strong but survivor is unreviewed");
}

#[test]
fn reviewed_untouched_and_not_viable_survivors_do_not_force_weak_lock() {
    let mut lock = fixtures::lock();
    lock.survivors.push(fixtures::reviewed_survivor());
    assert!(!lock.is_weak_lock(), "reviewed equivalent is not a weak lock");

    let mut untouched = fixtures::lock();
    untouched.survivors.push(Survivor {
        mutation_id: "m-2".to_owned(),
        function_id: "elsewhere".to_owned(),
        touched_function: false,
        reviewed: false,
        classification: SurvivorClass::Unreviewed,
    });
    assert!(!untouched.is_weak_lock());

    let mut not_viable = fixtures::lock();
    not_viable.survivors.push(Survivor {
        mutation_id: "m-3".to_owned(),
        function_id: "touched".to_owned(),
        touched_function: true,
        reviewed: false,
        classification: SurvivorClass::NotViable,
    });
    assert!(!not_viable.is_weak_lock(), "not_viable is reported separately");
}

#[test]
fn survivor_class_wire_values_are_closed() {
    assert_eq!(SurvivorClass::Unreviewed.as_str(), "unreviewed");
    assert_eq!(SurvivorClass::Equivalent.as_str(), "equivalent");
    assert_eq!(SurvivorClass::NotViable.as_str(), "not_viable");
    assert!(serde_json::from_str::<SurvivorClass>("\"equivalent\"").is_ok());
    assert!(serde_json::from_str::<SurvivorClass>("\"killed\"").is_err());
}

#[test]
fn survivors_must_be_sorted_and_unique() {
    let mut lock = fixtures::lock();
    let survivor = fixtures::reviewed_survivor();
    lock.survivors = vec![survivor.clone(), survivor];
    lock.integrity_checksum = lock.compute_integrity_checksum().expect("recomputed checksum");
    assert!(matches!(
        lock.validate(),
        Err(ModelError::InvalidStructure("survivors x-ordering mutationId"))
    ));
}

#[test]
fn stale_and_blocked_are_distinct_fail_closed_parity_verdicts() {
    assert_eq!(ParityVerdict::Stale.exit_code(), 3);
    assert_eq!(ParityVerdict::Tampered.exit_code(), 4);
    assert_eq!(ParityVerdict::WeakLock.exit_code(), 5);
    assert_eq!(ParityVerdict::Blocked.exit_code(), 6);
    for verdict in [ParityVerdict::Stale, ParityVerdict::Blocked] {
        assert_eq!(
            gate_verdict(true, verdict, PerfVerdict::Improved),
            GateVerdict::FailParity
        );
    }
}

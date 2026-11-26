#![forbid(unsafe_code)]

//! Two-replay stabilization with disclosed clock/random masks and the
//! train + holdout stable-count rule.

use crate::contracts::hash_chain::ContentId;
use crate::model::common::{EffectKind, Split};
use crate::model::error::ModelError;

use super::fixtures;

/// Independent stabilization oracle: a case is stable only after at least two
/// replays whose masked observed traces are byte-identical content IDs.
fn stable_after_replays(observed: &[ContentId]) -> bool {
    observed.len() >= 2 && observed.iter().all(|id| id == &observed[0])
}

#[test]
fn a_case_record_requires_at_least_two_stable_replays() {
    let mut case = fixtures::case("01", 1, false);
    case.stable_replays = 2;
    assert!(case.validate().is_ok());
    case.stable_replays = 1;
    assert!(matches!(case.validate(), Err(ModelError::InvalidStructure("stableReplays"))));
    case.stable_replays = 0;
    assert!(case.validate().is_err());
}

#[test]
fn stable_case_count_contribution_is_closed_to_zero_or_one() {
    let mut case = fixtures::case("01", 1, false);
    case.stable_case_count_contribution = 0;
    assert!(case.validate().is_ok());
    case.stable_case_count_contribution = 2;
    assert!(matches!(
        case.validate(),
        Err(ModelError::InvalidStructure("stableCaseCountContribution"))
    ));
}

#[test]
fn two_replays_must_be_byte_equal() {
    let a = fixtures::cid(21);
    let b = fixtures::cid(22);
    assert!(!stable_after_replays(&[a.clone()]));
    assert!(stable_after_replays(&[a.clone(), a.clone()]));
    assert!(!stable_after_replays(&[a.clone(), b.clone()]));
    assert!(stable_after_replays(&[a.clone(), a.clone(), a.clone()]));
    assert!(!stable_after_replays(&[a.clone(), a, b]));
}

#[test]
fn disclosed_mask_effect_kinds_are_closed_and_wire_exact() {
    assert_eq!(EffectKind::ClockMasked.as_str(), "clock-masked");
    assert_eq!(EffectKind::RandomMasked.as_str(), "random-masked");
    assert_eq!(
        serde_json::from_str::<EffectKind>("\"clock-masked\"").expect("clock mask"),
        EffectKind::ClockMasked
    );
    assert_eq!(
        serde_json::from_str::<EffectKind>("\"random-masked\"").expect("random mask"),
        EffectKind::RandomMasked
    );
    assert!(serde_json::from_str::<EffectKind>("\"unmasked\"").is_err());
}

#[test]
fn masks_do_not_lower_the_two_replay_floor() {
    let mut lock = fixtures::lock();
    lock.effects.push(crate::model::parity::Effect {
        kind: EffectKind::RandomMasked,
        name: "nonce".to_owned(),
        content_id: fixtures::cid(31),
    });
    assert_eq!(lock.effects.len(), 2);

    let observed = lock
        .cases
        .iter()
        .map(|case| case.observed_trace_content_id.clone())
        .collect::<Vec<_>>();
    assert!(observed.iter().all(|id| stable_after_replays(&[id.clone(), id.clone()])));
    assert!(lock.cases.iter().all(|case| case.stable_replays >= 2));
}

#[test]
fn stable_count_includes_holdout_but_not_excluded_cases() {
    let mut lock = fixtures::lock();
    assert_eq!(lock.stable_case_count(), 2);
    assert!(!lock.cases.iter().any(|case| case.split == Split::Holdout));

    lock.cases[1].split = Split::Holdout;
    assert_eq!(lock.stable_case_count(), 2, "train + holdout both contribute");

    lock.cases[2].excluded = false;
    lock.cases[2].stable_case_count_contribution = 1;
    assert_eq!(lock.stable_case_count(), 3);

    lock.cases[2].excluded = true;
    assert_eq!(lock.stable_case_count(), 2, "excluded cases never contribute");
}

#[test]
fn excluded_case_is_recorded_in_unverified() {
    let lock = fixtures::lock();
    let excluded = lock
        .cases
        .iter()
        .filter(|case| case.excluded)
        .map(|case| case.case_id.clone())
        .collect::<Vec<_>>();
    assert_eq!(excluded, vec!["03".to_owned()]);
    assert!(lock.unverified.iter().any(|item| item.case_id == "03"));
}

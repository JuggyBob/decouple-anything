#![forbid(unsafe_code)]

//! Mutation strength and survivor accounting.
//!
//! The kill-rate denominator follows the frozen mutation formula
//! `killed / (killed + survived + timed_out + not_viable)`. An `equivalent`
//! survivor is a classification, never a kill. `not_viable` is reported in its
//! own field. A weak lock is fail-closed.

use crate::contracts::status::ParityVerdict;
use crate::parity::lock::{MutationSummary, Survivor, SurvivorClassification};

pub const MIN_KILL_RATE: f64 = 0.90;
const RATE_TOLERANCE: f64 = 1e-9;

pub fn kill_rate(killed: u32, survived: u32, timed_out: u32, not_viable: u32) -> f64 {
    let denominator = killed
        .saturating_add(survived)
        .saturating_add(timed_out)
        .saturating_add(not_viable);
    if denominator == 0 {
        0.0
    } else {
        killed as f64 / denominator as f64
    }
}

/// Check the accounting invariants of a mutation summary.
pub fn validate_summary(summary: &MutationSummary) -> Result<(), ParityVerdict> {
    let expected_total = summary
        .killed
        .saturating_add(summary.survived)
        .saturating_add(summary.timed_out)
        .saturating_add(summary.not_viable);
    let expected_rate = kill_rate(
        summary.killed,
        summary.survived,
        summary.timed_out,
        summary.not_viable,
    );
    let rate_ok = (summary.kill_rate - expected_rate).abs() <= RATE_TOLERANCE;
    if summary.total != expected_total
        || summary.equivalent > summary.survived
        || !(0.0..=1.0).contains(&summary.kill_rate)
        || !rate_ok
    {
        return Err(ParityVerdict::Tampered);
    }
    Ok(())
}

/// A weak lock when the kill rate is under 0.90 or an unreviewed survivor lies
/// in a touched function. `equivalent` and `not_viable` never rescue a survivor.
pub fn strength_verdict(
    summary: &MutationSummary,
    survivors: &[Survivor],
) -> Result<(), ParityVerdict> {
    validate_summary(summary)?;
    if summary.kill_rate + RATE_TOLERANCE < MIN_KILL_RATE {
        return Err(ParityVerdict::WeakLock);
    }
    for survivor in survivors {
        if survivor.touched_function && !survivor.reviewed {
            return Err(ParityVerdict::WeakLock);
        }
    }
    Ok(())
}

pub fn survivor_is_kill(classification: SurvivorClassification) -> bool {
    // No survivor classification is a kill; this function exists so that a
    // caller cannot silently promote `equivalent` to a kill.
    let _ = classification;
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(killed: u32, total: u32) -> MutationSummary {
        let survived = total.saturating_sub(killed);
        MutationSummary {
            total,
            killed,
            survived,
            timed_out: 0,
            not_viable: 0,
            equivalent: 0,
            kill_rate: kill_rate(killed, survived, 0, 0),
        }
    }

    fn survivor(touched: bool, reviewed: bool, class: SurvivorClassification) -> Survivor {
        Survivor {
            mutation_id: "m1".to_owned(),
            function_id: "f1".to_owned(),
            touched_function: touched,
            reviewed,
            classification: class,
        }
    }

    #[test]
    fn frozen_formula_and_boundary() {
        assert_eq!(kill_rate(9, 1, 0, 0), 0.9);
        assert_eq!(kill_rate(0, 0, 0, 0), 0.0);
        assert_eq!(kill_rate(2, 1, 1, 0), 0.5);
        assert_eq!(strength_verdict(&summary(9, 10), &[]), Ok(()));
        assert_eq!(
            strength_verdict(&summary(8, 10), &[]),
            Err(ParityVerdict::WeakLock)
        );
    }

    #[test]
    fn unreviewed_touched_survivor_is_a_weak_lock() {
        let strong = summary(10, 10);
        assert_eq!(
            strength_verdict(
                &strong,
                &[survivor(true, false, SurvivorClassification::Equivalent)]
            ),
            Err(ParityVerdict::WeakLock)
        );
        assert_eq!(
            strength_verdict(
                &strong,
                &[survivor(true, true, SurvivorClassification::Equivalent)]
            ),
            Ok(())
        );
        assert_eq!(
            strength_verdict(
                &strong,
                &[survivor(false, false, SurvivorClassification::Unreviewed)]
            ),
            Ok(())
        );
    }

    #[test]
    fn equivalent_is_never_a_kill() {
        for class in [
            SurvivorClassification::Unreviewed,
            SurvivorClassification::Equivalent,
            SurvivorClassification::NotViable,
        ] {
            assert!(!survivor_is_kill(class));
        }
        let mut strong = summary(9, 10);
        strong.equivalent = 1;
        assert_eq!(validate_summary(&strong), Ok(()));
    }

    #[test]
    fn inconsistent_accounting_is_tampered() {
        let mut bad = summary(9, 10);
        bad.total = 11;
        assert_eq!(validate_summary(&bad), Err(ParityVerdict::Tampered));
        let mut bad = summary(9, 10);
        bad.kill_rate = 1.1;
        assert_eq!(validate_summary(&bad), Err(ParityVerdict::Tampered));
        let mut bad = summary(9, 10);
        bad.equivalent = 2;
        assert_eq!(validate_summary(&bad), Err(ParityVerdict::Tampered));
    }
}

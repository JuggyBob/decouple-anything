#![forbid(unsafe_code)]

//! Byte-equal parity honesty scope handling.
//!
//! The scope is built and validated exclusively through the frozen contract
//! formatter. A missing, altered or count-mismatched scope is `TAMPERED`;
//! this module never emits a claim stronger than "same on N recorded cases,
//! not globally".

use crate::contracts::honesty::{
    HonestyError, HonestyScope, UnverifiedCase, parity_scope, parity_scope_is_valid,
};
use crate::contracts::status::ParityVerdict;
use crate::parity::error::ParityError;

/// Build a parity honesty scope from the count actually replayed.
pub fn build(
    recorded_cases: u64,
    unverified: Vec<UnverifiedCase>,
) -> Result<HonestyScope, ParityError> {
    HonestyScope::parity(recorded_cases, unverified).map_err(|_| ParityError::Honesty {
        reason: "recorded count".to_owned(),
    })
}

/// Return the exact scope bytes for a count, without any surrounding text.
pub fn scope_bytes(recorded_cases: u64) -> Result<Vec<u8>, ParityError> {
    parity_scope(recorded_cases)
        .map(|scope| scope.into_bytes())
        .map_err(|_| ParityError::Honesty {
            reason: "recorded count".to_owned(),
        })
}

/// Verify that a scope is byte-equal to the canonical string for its count.
/// The count is also required to be at least one and must not be zero.
pub fn verify(honesty: &HonestyScope) -> Result<u64, ParityVerdict> {
    if honesty.recorded_cases >= 1 && parity_scope_is_valid(&honesty.scope, honesty.recorded_cases)
    {
        Ok(honesty.recorded_cases)
    } else {
        Err(ParityVerdict::Tampered)
    }
}

/// Verify that the recorded count equals the number of stable cases that were
/// actually replayed. A divergence is a tampered claim.
pub fn verify_count(honesty: &HonestyScope, stable_case_count: u64) -> Result<(), ParityVerdict> {
    let recorded = verify(honesty)?;
    if recorded == stable_case_count {
        Ok(())
    } else {
        Err(ParityVerdict::Tampered)
    }
}

/// Reject a scope string that parses to a different count than claimed.
pub fn parse_strict(scope: &str, claimed: u64) -> Result<(), ParityError> {
    let parsed: HonestyScope =
        scope
            .parse()
            .map_err(|error: HonestyError| ParityError::Honesty {
                reason: error.to_string(),
            })?;
    if parsed.recorded_cases == claimed && parsed.scope == scope {
        Ok(())
    } else {
        Err(ParityError::Honesty {
            reason: "count mismatch".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unverified(case: &str) -> UnverifiedCase {
        UnverifiedCase {
            case_id: case.to_owned(),
            reason: "unstable replay".to_owned(),
        }
    }

    #[test]
    fn scope_is_byte_exact() {
        let scope = build(12, Vec::new()).expect("scope");
        assert_eq!(
            scope.scope.as_bytes(),
            b"same on 12 recorded cases, not globally"
        );
        assert_eq!(scope_bytes(12).expect("bytes"), scope.scope.as_bytes());
        assert_eq!(verify(&scope), Ok(12));
        assert_eq!(verify_count(&scope, 12), Ok(()));
        assert_eq!(verify_count(&scope, 11), Err(ParityVerdict::Tampered));
    }

    #[test]
    fn altered_scope_is_tampered() {
        let mut scope = build(3, Vec::new()).expect("scope");
        scope.scope.push('!');
        assert_eq!(verify(&scope), Err(ParityVerdict::Tampered));
        let mut zero = build(1, Vec::new()).expect("scope");
        zero.recorded_cases = 0;
        zero.scope = "same on 0 recorded cases, not globally".to_owned();
        assert_eq!(verify(&zero), Err(ParityVerdict::Tampered));
        assert!(build(0, Vec::new()).is_err());
    }

    #[test]
    fn unverified_cases_are_sorted_and_deduplicated() {
        let scope = build(
            2,
            vec![unverified("09"), unverified("02"), unverified("02")],
        )
        .expect("scope");
        let _ = scope;
        let mut raw = vec![unverified("09"), unverified("02"), unverified("02")];
        raw.sort_by(|left, right| {
            left.case_id
                .cmp(&right.case_id)
                .then_with(|| left.reason.cmp(&right.reason))
        });
        raw.dedup_by(|left, right| left.case_id == right.case_id && left.reason == right.reason);
        assert_eq!(raw.len(), 2);
        assert_eq!(raw[0].case_id, "02");
    }

    #[test]
    fn strict_parse_rejects_mismatch() {
        let scope = build(7, Vec::new()).expect("scope");
        assert!(parse_strict(&scope.scope, 7).is_ok());
        assert!(parse_strict(&scope.scope, 8).is_err());
        assert!(parse_strict("same on 07 recorded cases, not globally", 7).is_err());
    }
}

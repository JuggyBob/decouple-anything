#![forbid(unsafe_code)]

//! Closed parity verdict vocabulary and disjoint exit-code mapping.
//!
//! This module never invents a verdict string. It re-exports the frozen
//! contract enums and proves that every parity verdict has exactly one exit
//! code and one canonical top-level status.

use crate::contracts::envelope::Layer;
use crate::contracts::status::{
    Confidence, GateVerdict, ParityVerdict, TopLevelStatus, gate_status, gate_verdict,
};
use crate::parity::error::ParityError;

pub fn verdict_str(verdict: ParityVerdict) -> &'static str {
    verdict.as_str()
}

pub fn exit_code(verdict: ParityVerdict) -> i32 {
    verdict.exit_code()
}

/// Total parity -> top-level status mapping. Fail-closed.
pub fn top_level_status(verdict: ParityVerdict) -> TopLevelStatus {
    match verdict {
        ParityVerdict::Parity => TopLevelStatus::Decoupled,
        ParityVerdict::Diff
        | ParityVerdict::Stale
        | ParityVerdict::Tampered
        | ParityVerdict::WeakLock => TopLevelStatus::ParityFailed,
        ParityVerdict::Inconclusive => TopLevelStatus::Inconclusive,
        ParityVerdict::Blocked => TopLevelStatus::Blocked,
    }
}

pub fn confidence(verdict: ParityVerdict) -> Confidence {
    match verdict {
        ParityVerdict::Parity => Confidence::High,
        ParityVerdict::Diff | ParityVerdict::Stale | ParityVerdict::WeakLock => Confidence::Medium,
        ParityVerdict::Inconclusive => Confidence::Low,
        ParityVerdict::Tampered | ParityVerdict::Blocked => Confidence::Unknown,
    }
}

/// True only for the seven frozen parity tokens; never a free-form string.
pub fn is_closed(token: &str) -> bool {
    matches!(
        token,
        "PARITY" | "DIFF" | "INCONCLUSIVE" | "STALE" | "TAMPERED" | "WEAK_LOCK" | "BLOCKED"
    )
}

/// The gate mapping is total and fail-closed. `TAMPERED` and `WEAK_LOCK` can
/// never be overridden by a flag, environment value, config or token.
pub fn mapped_gate(
    coupling_accepted: bool,
    parity: ParityVerdict,
    perf: crate::contracts::status::PerfVerdict,
) -> GateVerdict {
    gate_verdict(coupling_accepted, parity, perf)
}

pub fn mapped_gate_status(verdict: GateVerdict) -> TopLevelStatus {
    gate_status(verdict)
}

/// Detect the internal error where a verdict and its exit code disagree.
pub fn verify_verdict_exit(verdict: ParityVerdict, exit_code: i32) -> Result<(), ParityError> {
    if exit_code == verdict.exit_code() {
        Ok(())
    } else {
        Err(ParityError::VerdictExitMismatch)
    }
}

pub fn parity_layer() -> Layer {
    Layer::Parity
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::status::PerfVerdict;

    const ALL: [ParityVerdict; 7] = [
        ParityVerdict::Parity,
        ParityVerdict::Diff,
        ParityVerdict::Inconclusive,
        ParityVerdict::Stale,
        ParityVerdict::Tampered,
        ParityVerdict::WeakLock,
        ParityVerdict::Blocked,
    ];

    #[test]
    fn exit_codes_are_disjoint_and_match_contract() {
        let expected = [0, 1, 2, 3, 4, 5, 6];
        for (verdict, code) in ALL.iter().zip(expected) {
            assert_eq!(exit_code(*verdict), code);
            assert_eq!(verdict_str(*verdict), verdict.as_str());
            assert!(is_closed(verdict.as_str()));
            assert!(verify_verdict_exit(*verdict, code).is_ok());
            assert!(verify_verdict_exit(*verdict, code + 100).is_err());
        }
        let mut codes: Vec<i32> = ALL.iter().map(|v| exit_code(*v)).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), ALL.len());
    }

    #[test]
    fn only_seven_tokens_are_closed() {
        assert!(is_closed("WEAK_LOCK"));
        assert!(!is_closed("PASS"));
        assert!(!is_closed("SUCCESS"));
        assert!(!is_closed("PARITY "));
        assert_eq!(parity_layer(), Layer::Parity);
    }

    #[test]
    fn top_level_status_is_total() {
        assert_eq!(
            top_level_status(ParityVerdict::Parity),
            TopLevelStatus::Decoupled
        );
        for verdict in [
            ParityVerdict::Diff,
            ParityVerdict::Stale,
            ParityVerdict::Tampered,
            ParityVerdict::WeakLock,
        ] {
            assert_eq!(top_level_status(verdict), TopLevelStatus::ParityFailed);
        }
        assert_eq!(
            top_level_status(ParityVerdict::Inconclusive),
            TopLevelStatus::Inconclusive
        );
        assert_eq!(
            top_level_status(ParityVerdict::Blocked),
            TopLevelStatus::Blocked
        );
    }

    #[test]
    fn gate_mapping_is_fail_closed_for_tampered_and_weak_lock() {
        for parity in [ParityVerdict::Tampered, ParityVerdict::WeakLock] {
            assert_eq!(
                mapped_gate(true, parity, PerfVerdict::Improved),
                GateVerdict::FailParity
            );
        }
        assert_eq!(
            mapped_gate(false, ParityVerdict::Parity, PerfVerdict::Unchanged),
            GateVerdict::FailCoupling
        );
        assert_eq!(
            mapped_gate_status(GateVerdict::FailParity),
            TopLevelStatus::ParityFailed
        );
    }
}

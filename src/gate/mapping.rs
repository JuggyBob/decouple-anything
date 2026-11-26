#![forbid(unsafe_code)]

//! Frozen total mapping and the explicit refusal of every override.
//!
//! The verdict is a pure function of coupling acceptance, parity verdict and
//! performance verdict, with mutation strength folded into parity before the
//! mapping runs. No flag, environment value, config value or approval token is
//! consulted by the mapping.

use crate::contracts::status::{GateVerdict, ParityVerdict, PerfVerdict, gate_verdict};
use crate::model::parity::MINIMUM_KILL_RATE;

/// Requested bypasses. These are recorded as refused, never honored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GateControls {
    pub force_pass: bool,
    pub approval_token_present: bool,
    pub environment_override: bool,
}

impl GateControls {
    pub fn requests_override(self) -> bool {
        self.force_pass || self.approval_token_present || self.environment_override
    }
}

/// The five non-PARITY parity verdicts can never be promoted, regardless of
/// flags, configuration, environment or a claimed approval token.
pub const fn is_non_overridable(parity: ParityVerdict) -> bool {
    matches!(parity, ParityVerdict::Tampered | ParityVerdict::WeakLock)
}

/// Weak mutation evidence is folded into parity before the frozen mapping.
/// `equivalent` is a survivor classification, never a kill; `not_viable` is
/// reported separately and never turned into a pass.
pub const fn fail_closed_parity(
    reported: ParityVerdict,
    kill_rate: f64,
    unreviewed_touched_survivor: bool,
) -> ParityVerdict {
    if matches!(reported, ParityVerdict::Tampered) {
        ParityVerdict::Tampered
    } else if kill_rate < MINIMUM_KILL_RATE || unreviewed_touched_survivor {
        ParityVerdict::WeakLock
    } else {
        reported
    }
}

/// The frozen precedence table. Coupling has first precedence; every other
/// non-PARITY parity verdict fails parity, including parity `INCONCLUSIVE`.
pub const fn total_mapping(
    coupling_accepted: bool,
    parity: ParityVerdict,
    perf: PerfVerdict,
) -> GateVerdict {
    gate_verdict(coupling_accepted, parity, perf)
}

/// Stable reason code for a mapped verdict. Codes are uppercase machine tokens
/// from the closed vocabulary pattern; user-facing text uses canonical status.
pub const fn mapping_reason_code(
    coupling_accepted: bool,
    parity: ParityVerdict,
    perf: PerfVerdict,
) -> &'static str {
    if !coupling_accepted {
        "COUPLING_REJECTED"
    } else if !matches!(parity, ParityVerdict::Parity) {
        "PARITY_NOT_PARITY"
    } else {
        match perf {
            PerfVerdict::Regressed => "PERF_REGRESSED",
            PerfVerdict::Inconclusive => "PERF_INCONCLUSIVE",
            PerfVerdict::Unchanged | PerfVerdict::Improved => "GATE_PASS",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_is_total_and_disjoint() {
        let parities = [
            ParityVerdict::Parity,
            ParityVerdict::Diff,
            ParityVerdict::Inconclusive,
            ParityVerdict::Stale,
            ParityVerdict::Tampered,
            ParityVerdict::WeakLock,
            ParityVerdict::Blocked,
        ];
        let perfs = [
            PerfVerdict::Improved,
            PerfVerdict::Unchanged,
            PerfVerdict::Regressed,
            PerfVerdict::Inconclusive,
        ];
        for parity in parities {
            for perf in perfs {
                let accepted = total_mapping(true, parity, perf);
                let rejected = total_mapping(false, parity, perf);
                assert_eq!(rejected, GateVerdict::FailCoupling);
                assert_eq!(rejected.exit_code(), 9);
                let expected = match (parity, perf) {
                    (ParityVerdict::Parity, PerfVerdict::Regressed) => GateVerdict::FailPerf,
                    (ParityVerdict::Parity, PerfVerdict::Inconclusive) => GateVerdict::Inconclusive,
                    (ParityVerdict::Parity, _) => GateVerdict::Pass,
                    _ => GateVerdict::FailParity,
                };
                assert_eq!(accepted, expected);
                assert_eq!(
                    accepted.exit_code(),
                    match accepted {
                        GateVerdict::Pass => 0,
                        GateVerdict::FailParity => 4,
                        GateVerdict::FailPerf => 7,
                        GateVerdict::FailCoupling => 9,
                        GateVerdict::Inconclusive => 8,
                    }
                );
            }
        }
    }

    #[test]
    fn tampered_and_weak_lock_are_non_overridable() {
        assert!(is_non_overridable(ParityVerdict::Tampered));
        assert!(is_non_overridable(ParityVerdict::WeakLock));
        assert!(!is_non_overridable(ParityVerdict::Parity));
        assert!(!is_non_overridable(ParityVerdict::Blocked));
        let controls = GateControls {
            force_pass: true,
            approval_token_present: true,
            environment_override: true,
        };
        assert!(controls.requests_override());
        assert_eq!(
            total_mapping(true, ParityVerdict::Tampered, PerfVerdict::Improved),
            GateVerdict::FailParity
        );
        assert_eq!(
            total_mapping(true, ParityVerdict::WeakLock, PerfVerdict::Unchanged),
            GateVerdict::FailParity
        );
    }

    #[test]
    fn weak_mutation_evidence_folds_into_parity() {
        assert_eq!(
            fail_closed_parity(ParityVerdict::Parity, 0.95, false),
            ParityVerdict::Parity
        );
        assert_eq!(
            fail_closed_parity(ParityVerdict::Parity, 0.89, false),
            ParityVerdict::WeakLock
        );
        assert_eq!(
            fail_closed_parity(ParityVerdict::Parity, 1.0, true),
            ParityVerdict::WeakLock
        );
        assert_eq!(
            fail_closed_parity(ParityVerdict::Tampered, 1.0, true),
            ParityVerdict::Tampered
        );
    }

    #[test]
    fn reason_codes_match_mapping() {
        assert_eq!(
            mapping_reason_code(false, ParityVerdict::Parity, PerfVerdict::Improved),
            "COUPLING_REJECTED"
        );
        assert_eq!(
            mapping_reason_code(true, ParityVerdict::Diff, PerfVerdict::Improved),
            "PARITY_NOT_PARITY"
        );
        assert_eq!(
            mapping_reason_code(true, ParityVerdict::Parity, PerfVerdict::Regressed),
            "PERF_REGRESSED"
        );
        assert_eq!(
            mapping_reason_code(true, ParityVerdict::Parity, PerfVerdict::Inconclusive),
            "PERF_INCONCLUSIVE"
        );
        assert_eq!(
            mapping_reason_code(true, ParityVerdict::Parity, PerfVerdict::Unchanged),
            "GATE_PASS"
        );
    }
}

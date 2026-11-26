#![forbid(unsafe_code)]

//! Canonical statuses, exit codes and total gate mapping.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const CONTRACT_VERSION: &str = "v1.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TopLevelStatus {
    Decoupled,
    ParityFailed,
    PerfRegressed,
    StructureFailed,
    Inconclusive,
    Blocked,
    NeedsInput,
    Unsupported,
}

impl TopLevelStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decoupled => "DECOUPLED",
            Self::ParityFailed => "PARITY_FAILED",
            Self::PerfRegressed => "PERF_REGRESSED",
            Self::StructureFailed => "STRUCTURE_FAILED",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Blocked => "BLOCKED",
            Self::NeedsInput => "NEEDS_INPUT",
            Self::Unsupported => "UNSUPPORTED",
        }
    }

    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Decoupled => 0,
            Self::ParityFailed => 4,
            Self::PerfRegressed => 7,
            Self::StructureFailed => 9,
            Self::Inconclusive => 8,
            Self::Blocked => 6,
            Self::NeedsInput => 2,
            Self::Unsupported => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParityVerdict {
    Parity,
    Diff,
    Inconclusive,
    Stale,
    Tampered,
    WeakLock,
    Blocked,
}

impl ParityVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parity => "PARITY",
            Self::Diff => "DIFF",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Stale => "STALE",
            Self::Tampered => "TAMPERED",
            Self::WeakLock => "WEAK_LOCK",
            Self::Blocked => "BLOCKED",
        }
    }

    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Parity => 0,
            Self::Diff => 1,
            Self::Inconclusive => 2,
            Self::Stale => 3,
            Self::Tampered => 4,
            Self::WeakLock => 5,
            Self::Blocked => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PerfVerdict {
    Improved,
    Unchanged,
    Regressed,
    Inconclusive,
}

impl PerfVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Improved => "IMPROVED",
            Self::Unchanged => "UNCHANGED",
            Self::Regressed => "REGRESSED",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }

    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Improved | Self::Unchanged => 0,
            Self::Regressed => 7,
            Self::Inconclusive => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateVerdict {
    Pass,
    FailParity,
    FailPerf,
    FailCoupling,
    Inconclusive,
}

impl GateVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::FailParity => "FAIL_PARITY",
            Self::FailPerf => "FAIL_PERF",
            Self::FailCoupling => "FAIL_COUPLING",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }

    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Pass => 0,
            Self::FailParity => 4,
            Self::FailPerf => 7,
            Self::FailCoupling => 9,
            Self::Inconclusive => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
}

impl Confidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }
}

/// Total, fail-closed gate mapping. Coupling failure has first precedence.
pub const fn gate_verdict(
    coupling_accepted: bool,
    parity: ParityVerdict,
    perf: PerfVerdict,
) -> GateVerdict {
    if !coupling_accepted {
        GateVerdict::FailCoupling
    } else if !matches!(parity, ParityVerdict::Parity) {
        GateVerdict::FailParity
    } else {
        match perf {
            PerfVerdict::Regressed => GateVerdict::FailPerf,
            PerfVerdict::Inconclusive => GateVerdict::Inconclusive,
            PerfVerdict::Unchanged | PerfVerdict::Improved => GateVerdict::Pass,
        }
    }
}

pub const fn gate_status(verdict: GateVerdict) -> TopLevelStatus {
    match verdict {
        GateVerdict::Pass => TopLevelStatus::Decoupled,
        GateVerdict::FailParity => TopLevelStatus::ParityFailed,
        GateVerdict::FailPerf => TopLevelStatus::PerfRegressed,
        GateVerdict::FailCoupling => TopLevelStatus::StructureFailed,
        GateVerdict::Inconclusive => TopLevelStatus::Inconclusive,
    }
}

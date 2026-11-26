#![forbid(unsafe_code)]

//! Exact honesty-scope formatting and validation.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use thiserror::Error;

pub const PARITY_SCOPE_PREFIX: &str = "same on ";
pub const PARITY_SCOPE_SUFFIX: &str = " recorded cases, not globally";
pub const PERF_SCOPE_PREFIX: &str = "same on ";
pub const PERF_SCOPE_SUFFIX: &str = " workloads on this machine, not globally";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HonestyError {
    #[error("recorded count must be at least one")]
    ZeroCount,
    #[error("scope does not match the required count and wording")]
    Mismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnverifiedCase {
    pub case_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HonestyScope {
    pub scope: String,
    pub recorded_cases: u64,
}

impl HonestyScope {
    pub fn parity(
        recorded_cases: u64,
        mut unverified: Vec<UnverifiedCase>,
    ) -> Result<Self, HonestyError> {
        let scope = parity_scope(recorded_cases)?;
        unverified.sort_by(|left, right| {
            left.case_id
                .cmp(&right.case_id)
                .then_with(|| left.reason.cmp(&right.reason))
        });
        unverified
            .dedup_by(|left, right| left.case_id == right.case_id && left.reason == right.reason);
        let _ = unverified;
        Ok(Self {
            scope,
            recorded_cases,
        })
    }

    pub fn is_valid(&self) -> bool {
        parity_scope_is_valid(&self.scope, self.recorded_cases)
    }
}

impl FromStr for HonestyScope {
    type Err = HonestyError;

    fn from_str(scope: &str) -> Result<Self, Self::Err> {
        let digits = scope
            .strip_prefix(PARITY_SCOPE_PREFIX)
            .and_then(|value| value.strip_suffix(PARITY_SCOPE_SUFFIX))
            .ok_or(HonestyError::Mismatch)?;
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(HonestyError::Mismatch);
        }
        let recorded_cases = digits.parse::<u64>().map_err(|_| HonestyError::Mismatch)?;
        if recorded_cases == 0 {
            return Err(HonestyError::ZeroCount);
        }
        Ok(Self {
            scope: scope.to_owned(),
            recorded_cases,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PerfHonestyScope {
    pub scope: String,
    pub recorded_workloads: u64,
}

impl PerfHonestyScope {
    pub fn new(recorded_workloads: u64) -> Result<Self, HonestyError> {
        Ok(Self {
            scope: perf_honesty_scope(recorded_workloads)?,
            recorded_workloads,
        })
    }

    pub fn is_valid(&self) -> bool {
        perf_honesty_scope_is_valid(&self.scope, self.recorded_workloads)
    }
}

pub fn parity_scope(recorded_cases: u64) -> Result<String, HonestyError> {
    if recorded_cases == 0 {
        return Err(HonestyError::ZeroCount);
    }
    Ok(format!(
        "{PARITY_SCOPE_PREFIX}{recorded_cases}{PARITY_SCOPE_SUFFIX}"
    ))
}

pub fn parity_scope_is_valid(scope: &str, recorded_cases: u64) -> bool {
    parity_scope(recorded_cases)
        .map(|expected| expected == scope)
        .unwrap_or(false)
}

pub fn perf_honesty_scope(recorded_workloads: u64) -> Result<String, HonestyError> {
    if recorded_workloads == 0 {
        return Err(HonestyError::ZeroCount);
    }
    Ok(format!(
        "{PERF_SCOPE_PREFIX}{recorded_workloads}{PERF_SCOPE_SUFFIX}"
    ))
}

pub fn perf_honesty_scope_is_valid(scope: &str, recorded_workloads: u64) -> bool {
    perf_honesty_scope(recorded_workloads)
        .map(|expected| expected == scope)
        .unwrap_or(false)
}

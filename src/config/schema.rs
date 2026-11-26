#![forbid(unsafe_code)]

//! Frozen v1.0.0 schema types mirroring `contracts/config.schema.json`.
//!
//! Every struct uses `deny_unknown_fields`; there is no field anywhere in this
//! module that can hold an executable, a shell, a URL, an authentication value,
//! a redaction relaxation or an escaping path.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

use crate::error::ConfigError;

/// The only contract version this schema accepts.
pub const CONTRACT_VERSION_VALUE: &str = "v1.0.0";

pub const LIMITS_ARTIFACT_BYTES: u64 = 26_214_400;
pub const LIMITS_DECOMPRESSED_BYTES: u64 = 104_857_600;
pub const LIMITS_ENTRY_BYTES: u64 = 8_388_608;
pub const LIMITS_ENTRIES: u32 = 500;
pub const LIMITS_LINE_BYTES: u32 = 16_384;
pub const LIMITS_CAPTURED_BYTES: u64 = 1_048_576;
pub const LIMITS_EMITTED_BYTES: u64 = 8_192;
pub const LIMITS_RUNNER_SECONDS: u32 = 120;
pub const LIMITS_HARD_SECONDS: u32 = 600;
pub const LIMITS_MAX_SPAWNS: u32 = 20;
pub const LIMITS_MODE: &str = "0700";

pub const PARITY_STABILIZATION_REPLAYS: u32 = 2;
pub const PARITY_ADVERSARIAL_CASES: u32 = 20;
pub const PARITY_MINIMUM_KILL_RATE: f64 = 0.9;
pub const PARITY_DISCLOSE_MASKS: bool = true;

pub const PERF_MIN_RUNS: u32 = 10;
pub const PERF_PREFERRED_RUNS: u32 = 20;
pub const PERF_WARMUP_COUNT: u32 = 3;
pub const PERF_BLOCK_PATTERN: &str = "ABBA";
pub const PERF_ALPHA: f64 = 0.05;
pub const PERF_LOWER_RATIO: f64 = 0.95;
pub const PERF_UPPER_RATIO: f64 = 1.05;
pub const PERF_HARD_UPPER_CI_RATIO: f64 = 1.1;
pub const PERF_MAX_CV: f64 = 0.1;

pub const DEFAULT_WORKTREE_RELATIVE: &str = ".decouple/worktree";
pub const DEFAULT_STATE_RELATIVE: &str = ".decouple/state";

/// The three frozen languages, declared in lexicographic order.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    JavaScript,
    Python,
    TypeScript,
}

impl Language {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::TypeScript => "typescript",
        }
    }

    pub const ALL: [Self; 3] = [Self::JavaScript, Self::Python, Self::TypeScript];
}

impl FromStr for Language {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "javascript" => Ok(Self::JavaScript),
            "python" => Ok(Self::Python),
            "typescript" => Ok(Self::TypeScript),
            other => Err(ConfigError::InvalidValue {
                field: "languages".to_owned(),
                reason: format!("unknown language '{other}'"),
            }),
        }
    }
}

/// Output format; JSON mode emits exactly one object-root envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Json,
    Text,
}

impl OutputFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Text => "text",
        }
    }
}

impl FromStr for OutputFormat {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "json" => Ok(Self::Json),
            "text" => Ok(Self::Text),
            other => Err(ConfigError::InvalidValue {
                field: "format".to_owned(),
                reason: format!("unknown output format '{other}'"),
            }),
        }
    }
}

/// Frozen, fully-resolved configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub contract_version: String,
    pub project: Project,
    pub languages: Vec<Language>,
    pub limits: Limits,
    pub parity: Parity,
    pub perf: Perf,
    pub output: Output,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Project {
    pub root: String,
    pub worktree_relative: String,
    pub state_relative: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    pub artifact_bytes: u64,
    pub decompressed_bytes: u64,
    pub entry_bytes: u64,
    pub entries: u32,
    pub line_bytes: u32,
    pub captured_bytes: u64,
    pub emitted_bytes: u64,
    pub runner_seconds: u32,
    pub hard_seconds: u32,
    pub max_spawns: u32,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parity {
    pub stabilization_replays: u32,
    pub adversarial_cases: u32,
    pub minimum_kill_rate: f64,
    pub disclose_masks: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Perf {
    pub runs: u32,
    pub preferred_runs: u32,
    pub warmup_count: u32,
    pub block_pattern: String,
    pub alpha: f64,
    pub lower_ratio: f64,
    pub upper_ratio: f64,
    pub hard_upper_ci_ratio: f64,
    pub max_cv: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Output {
    pub format: OutputFormat,
    pub redact: bool,
    pub posted: bool,
}

/// A sparse configuration layer. Only frozen, safe fields can be present.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<PartialProject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub languages: Option<Vec<Language>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<PartialLimits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parity: Option<PartialParity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perf: Option<PartialPerf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<PartialOutput>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialProject {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_relative: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_relative: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decompressed_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captured_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emitted_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hard_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_spawns: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialParity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stabilization_replays: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adversarial_cases: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_kill_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclose_masks: Option<bool>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialPerf {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_runs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warmup_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpha: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lower_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upper_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hard_upper_ci_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cv: Option<f64>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<OutputFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redact: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posted: Option<bool>,
}

/// Compiled defaults: the lowest-precedence layer.
pub fn compiled_defaults() -> Config {
    Config {
        contract_version: CONTRACT_VERSION_VALUE.to_owned(),
        project: Project {
            root: ".".to_owned(),
            worktree_relative: DEFAULT_WORKTREE_RELATIVE.to_owned(),
            state_relative: DEFAULT_STATE_RELATIVE.to_owned(),
        },
        languages: Language::ALL.to_vec(),
        limits: Limits {
            artifact_bytes: LIMITS_ARTIFACT_BYTES,
            decompressed_bytes: LIMITS_DECOMPRESSED_BYTES,
            entry_bytes: LIMITS_ENTRY_BYTES,
            entries: LIMITS_ENTRIES,
            line_bytes: LIMITS_LINE_BYTES,
            captured_bytes: LIMITS_CAPTURED_BYTES,
            emitted_bytes: LIMITS_EMITTED_BYTES,
            runner_seconds: LIMITS_RUNNER_SECONDS,
            hard_seconds: LIMITS_HARD_SECONDS,
            max_spawns: LIMITS_MAX_SPAWNS,
            mode: LIMITS_MODE.to_owned(),
        },
        parity: Parity {
            stabilization_replays: PARITY_STABILIZATION_REPLAYS,
            adversarial_cases: PARITY_ADVERSARIAL_CASES,
            minimum_kill_rate: PARITY_MINIMUM_KILL_RATE,
            disclose_masks: PARITY_DISCLOSE_MASKS,
        },
        perf: Perf {
            runs: PERF_MIN_RUNS,
            preferred_runs: PERF_PREFERRED_RUNS,
            warmup_count: PERF_WARMUP_COUNT,
            block_pattern: PERF_BLOCK_PATTERN.to_owned(),
            alpha: PERF_ALPHA,
            lower_ratio: PERF_LOWER_RATIO,
            upper_ratio: PERF_UPPER_RATIO,
            hard_upper_ci_ratio: PERF_HARD_UPPER_CI_RATIO,
            max_cv: PERF_MAX_CV,
        },
        output: Output {
            format: OutputFormat::Json,
            redact: true,
            posted: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_lexicographically_sorted_and_unique() {
        let defaults = compiled_defaults();
        let mut sorted = defaults.languages.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(defaults.languages, sorted);
        assert!(!defaults.languages.is_empty());
    }

    #[test]
    fn defaults_are_valid() {
        assert!(compiled_defaults().validate().is_ok());
    }

    #[test]
    fn language_and_format_roundtrip() {
        assert_eq!("typescript".parse::<Language>(), Ok(Language::TypeScript));
        assert_eq!(Language::JavaScript.as_str(), "javascript");
        assert_eq!("json".parse::<OutputFormat>(), Ok(OutputFormat::Json));
    }
}

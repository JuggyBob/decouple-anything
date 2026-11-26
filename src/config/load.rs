#![forbid(unsafe_code)]

//! Frozen precedence resolution: flags > `DECOUPLE_*` env > project TOML >
//! user TOML > compiled defaults.
//!
//! The resolver is pure over supplied text and environment pairs. Only the
//! explicitly named file helpers touch the filesystem, and they never follow
//! symbolic links or read more than a fixed number of bytes.

use std::path::{Path, PathBuf};

use crate::config::schema::{
    CONTRACT_VERSION_VALUE, Config, LIMITS_ARTIFACT_BYTES, LIMITS_CAPTURED_BYTES,
    LIMITS_DECOMPRESSED_BYTES, LIMITS_EMITTED_BYTES, LIMITS_ENTRIES, LIMITS_ENTRY_BYTES,
    LIMITS_HARD_SECONDS, LIMITS_LINE_BYTES, LIMITS_MAX_SPAWNS, LIMITS_MODE, LIMITS_RUNNER_SECONDS,
    Language, Limits, Output, OutputFormat, PARITY_ADVERSARIAL_CASES, PARITY_DISCLOSE_MASKS,
    PARITY_MINIMUM_KILL_RATE, PARITY_STABILIZATION_REPLAYS, PERF_ALPHA, PERF_BLOCK_PATTERN,
    PERF_HARD_UPPER_CI_RATIO, PERF_LOWER_RATIO, PERF_MAX_CV, PERF_MIN_RUNS, PERF_PREFERRED_RUNS,
    PERF_UPPER_RATIO, PERF_WARMUP_COUNT, Parity, PartialConfig, PartialLimits, PartialOutput,
    PartialParity, PartialPerf, PartialProject, Perf, Project, compiled_defaults,
};
use crate::error::ConfigError;
use crate::util::path::{RelativePath, validate_relative_path};

/// The only `DECOUPLE_*` variables the resolver will accept.
pub const ENV_LANGUAGES: &str = "DECOUPLE_LANGUAGES";
pub const ENV_WORKTREE_RELATIVE: &str = "DECOUPLE_PROJECT_WORKTREE_RELATIVE";
pub const ENV_STATE_RELATIVE: &str = "DECOUPLE_PROJECT_STATE_RELATIVE";
pub const ENV_FORMAT: &str = "DECOUPLE_OUTPUT_FORMAT";
pub const ENV_ALLOWED: &[&str] = &[
    ENV_LANGUAGES,
    ENV_WORKTREE_RELATIVE,
    ENV_STATE_RELATIVE,
    ENV_FORMAT,
];

/// TOML keys that must never appear anywhere in a configuration document.
pub const FORBIDDEN_KEYS: &[&str] = &[
    "executable",
    "executablePath",
    "shell",
    "shellPath",
    "url",
    "uri",
    "endpoint",
    "allowShell",
    "allow_shell",
    "noRedact",
    "no_redact",
    "includePii",
    "include_pii",
    "allowLocalDb",
    "allow_local_db",
    "auth",
    "token",
    "password",
    "secret",
    "credential",
    "program",
    "command",
    "args",
    "argv",
];

/// Maximum bytes read from any configuration file.
pub const MAX_CONFIG_FILE_BYTES: u64 = 1_048_576;

/// Sparse command-line overrides. No executable, shell, URL or relaxation can be expressed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CliOverrides {
    pub languages: Option<Vec<String>>,
    pub worktree_relative: Option<String>,
    pub state_relative: Option<String>,
    pub format: Option<String>,
}

impl CliOverrides {
    /// Convert flags into the highest-precedence sparse layer.
    pub fn to_partial(&self) -> Result<PartialConfig, ConfigError> {
        let mut partial = PartialConfig::default();
        if let Some(values) = &self.languages {
            partial.languages = Some(parse_languages(&values.join(","), "flag")?);
        }
        if let Some(value) = &self.worktree_relative {
            validate_relative_path(value).map_err(|error| ConfigError::InvalidFlag {
                name: "--project".to_owned(),
                reason: error.to_string(),
            })?;
            partial
                .project
                .get_or_insert_with(PartialProject::default)
                .worktree_relative = Some(value.clone());
        }
        if let Some(value) = &self.state_relative {
            validate_relative_path(value).map_err(|error| ConfigError::InvalidFlag {
                name: "--state".to_owned(),
                reason: error.to_string(),
            })?;
            partial
                .project
                .get_or_insert_with(PartialProject::default)
                .state_relative = Some(value.clone());
        }
        if let Some(value) = &self.format {
            let format =
                value
                    .parse::<OutputFormat>()
                    .map_err(|error| ConfigError::InvalidFlag {
                        name: "--format".to_owned(),
                        reason: error.to_string(),
                    })?;
            partial
                .output
                .get_or_insert_with(PartialOutput::default)
                .format = Some(format);
        }
        Ok(partial)
    }
}

/// Collect only `DECOUPLE_*` variables from the process environment.
pub fn collect_decouple_env() -> Vec<(String, String)> {
    std::env::vars()
        .filter(|(name, _)| name.starts_with("DECOUPLE_"))
        .collect()
}

/// Resolve the frozen precedence order over already-read configuration text.
pub fn resolve(
    project_toml: Option<&str>,
    user_toml: Option<&str>,
    environment: &[(String, String)],
    flags: &CliOverrides,
) -> Result<Config, ConfigError> {
    let mut merged = PartialConfig::default();
    if let Some(text) = user_toml {
        merged.merge(parse_layer(text, "user TOML")?);
    }
    if let Some(text) = project_toml {
        merged.merge(parse_layer(text, "project TOML")?);
    }
    merged.merge(parse_environment(environment)?);
    merged.merge(flags.to_partial()?);
    let config = merged.into_config();
    config.validate()?;
    Ok(config)
}

/// Resolve by reading the two optional configuration files safely.
pub fn resolve_from_files(
    project_root: &Path,
    project_file_relative: &str,
    user_app: &str,
    user_file: &str,
    environment: &[(String, String)],
    flags: &CliOverrides,
) -> Result<Config, ConfigError> {
    let project_name =
        RelativePath::new(project_file_relative).map_err(|error| ConfigError::InvalidValue {
            field: "config".to_owned(),
            reason: error.to_string(),
        })?;
    let project_path = project_root.join(project_name.as_str());
    let project_text = if project_path.is_file() {
        Some(read_config_file(&project_path)?)
    } else {
        None
    };
    let user_path = user_config_path(user_app, user_file)?;
    let user_text = if user_path.is_file() {
        Some(read_config_file(&user_path)?)
    } else {
        None
    };
    resolve(
        project_text.as_deref(),
        user_text.as_deref(),
        environment,
        flags,
    )
}

/// Locate the user-level configuration file inside the OS config directory.
pub fn user_config_path(app: &str, file_name: &str) -> Result<PathBuf, ConfigError> {
    let app_name = RelativePath::new(app).map_err(|error| ConfigError::InvalidValue {
        field: "userConfigApp".to_owned(),
        reason: error.to_string(),
    })?;
    let relative_file =
        RelativePath::new(file_name).map_err(|error| ConfigError::InvalidValue {
            field: "userConfigFile".to_owned(),
            reason: error.to_string(),
        })?;
    let base = dirs::config_dir().ok_or(ConfigError::NoUserConfigDir)?;
    Ok(base.join(app_name.as_str()).join(relative_file.as_str()))
}

/// Read a configuration file without following links or exceeding the size cap.
pub fn read_config_file(path: &Path) -> Result<String, ConfigError> {
    let display = path.to_string_lossy().into_owned();
    let metadata = std::fs::symlink_metadata(path).map_err(|error| ConfigError::Io {
        path: display.clone(),
        reason: error.to_string(),
    })?;
    if metadata.file_type().is_symlink() {
        return Err(ConfigError::Symlink { path: display });
    }
    if !metadata.is_file() {
        return Err(ConfigError::Io {
            path: display,
            reason: "not a regular file".to_owned(),
        });
    }
    if metadata.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::TooLarge {
            path: display,
            limit: MAX_CONFIG_FILE_BYTES,
        });
    }
    let bytes = std::fs::read(path).map_err(|error| ConfigError::Io {
        path: display.clone(),
        reason: error.to_string(),
    })?;
    String::from_utf8(bytes).map_err(|error| ConfigError::Io {
        path: display,
        reason: error.to_string(),
    })
}

/// Parse one TOML layer after scanning raw keys for forbidden control fields.
pub fn parse_layer(text: &str, label: &str) -> Result<PartialConfig, ConfigError> {
    reject_forbidden_keys(text)?;
    toml::from_str::<PartialConfig>(text).map_err(|error| ConfigError::Parse {
        message: format!("{label}: {error}"),
    })
}

/// Reject forbidden keys recursively before typed deserialization.
pub fn reject_forbidden_keys(text: &str) -> Result<(), ConfigError> {
    let value = toml::from_str::<toml::Value>(text).map_err(|error| ConfigError::Parse {
        message: error.to_string(),
    })?;
    let mut found = Vec::new();
    scan_toml_value(&value, &mut found);
    found.sort();
    found.dedup();
    match found.first() {
        Some(key) => Err(ConfigError::ForbiddenKey { key: key.clone() }),
        None => Ok(()),
    }
}

fn scan_toml_value(value: &toml::Value, found: &mut Vec<String>) {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table.iter() {
                if FORBIDDEN_KEYS
                    .iter()
                    .any(|forbidden| forbidden.eq_ignore_ascii_case(key))
                {
                    found.push(key.clone());
                }
                scan_toml_value(child, found);
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                scan_toml_value(item, found);
            }
        }
        _ => {}
    }
}

/// Translate validated `DECOUPLE_*` pairs into the environment layer.
pub fn parse_environment(pairs: &[(String, String)]) -> Result<PartialConfig, ConfigError> {
    let mut partial = PartialConfig::default();
    for (name, value) in pairs {
        if !name.starts_with("DECOUPLE_") {
            continue;
        }
        match name.as_str() {
            ENV_LANGUAGES => {
                partial.languages = Some(parse_languages(value, "environment")?);
            }
            ENV_WORKTREE_RELATIVE => {
                validate_relative_path(value).map_err(|error| ConfigError::InvalidEnvironment {
                    name: name.clone(),
                    reason: error.to_string(),
                })?;
                partial
                    .project
                    .get_or_insert_with(PartialProject::default)
                    .worktree_relative = Some(value.clone());
            }
            ENV_STATE_RELATIVE => {
                validate_relative_path(value).map_err(|error| ConfigError::InvalidEnvironment {
                    name: name.clone(),
                    reason: error.to_string(),
                })?;
                partial
                    .project
                    .get_or_insert_with(PartialProject::default)
                    .state_relative = Some(value.clone());
            }
            ENV_FORMAT => {
                let format = value.parse::<OutputFormat>().map_err(|error| {
                    ConfigError::InvalidEnvironment {
                        name: name.clone(),
                        reason: error.to_string(),
                    }
                })?;
                partial
                    .output
                    .get_or_insert_with(PartialOutput::default)
                    .format = Some(format);
            }
            _ => return Err(ConfigError::UnknownEnvironment { name: name.clone() }),
        }
    }
    Ok(partial)
}

fn parse_languages(value: &str, source: &str) -> Result<Vec<Language>, ConfigError> {
    let mut languages: Vec<Language> = value
        .split(',')
        .map(|item| item.trim().parse::<Language>())
        .collect::<Result<Vec<_>, _>>()?;
    if languages.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "languages".to_owned(),
            reason: format!("{source} supplied an empty language list"),
        });
    }
    languages.sort();
    languages.dedup();
    Ok(languages)
}

impl PartialConfig {
    /// Overlay a higher-precedence layer onto this one.
    pub fn merge(&mut self, higher: PartialConfig) {
        if higher.contract_version.is_some() {
            self.contract_version = higher.contract_version;
        }
        if let Some(project) = higher.project {
            self.project
                .get_or_insert_with(PartialProject::default)
                .merge(project);
        }
        if higher.languages.is_some() {
            self.languages = higher.languages;
        }
        if let Some(limits) = higher.limits {
            self.limits
                .get_or_insert_with(PartialLimits::default)
                .merge(limits);
        }
        if let Some(parity) = higher.parity {
            self.parity
                .get_or_insert_with(PartialParity::default)
                .merge(parity);
        }
        if let Some(perf) = higher.perf {
            self.perf
                .get_or_insert_with(PartialPerf::default)
                .merge(perf);
        }
        if let Some(output) = higher.output {
            self.output
                .get_or_insert_with(PartialOutput::default)
                .merge(output);
        }
    }

    /// Fill every absent field from compiled defaults.
    pub fn into_config(self) -> Config {
        let defaults = compiled_defaults();
        Config {
            contract_version: self.contract_version.unwrap_or(defaults.contract_version),
            project: into_project(self.project, defaults.project),
            languages: self.languages.unwrap_or(defaults.languages),
            limits: into_limits(self.limits, defaults.limits),
            parity: into_parity(self.parity, defaults.parity),
            perf: into_perf(self.perf, defaults.perf),
            output: into_output(self.output, defaults.output),
        }
    }
}

fn into_project(partial: Option<PartialProject>, defaults: Project) -> Project {
    match partial {
        None => defaults,
        Some(partial) => Project {
            root: partial.root.unwrap_or(defaults.root),
            worktree_relative: partial
                .worktree_relative
                .unwrap_or(defaults.worktree_relative),
            state_relative: partial.state_relative.unwrap_or(defaults.state_relative),
        },
    }
}

fn into_limits(partial: Option<PartialLimits>, defaults: Limits) -> Limits {
    match partial {
        None => defaults,
        Some(partial) => Limits {
            artifact_bytes: partial.artifact_bytes.unwrap_or(defaults.artifact_bytes),
            decompressed_bytes: partial
                .decompressed_bytes
                .unwrap_or(defaults.decompressed_bytes),
            entry_bytes: partial.entry_bytes.unwrap_or(defaults.entry_bytes),
            entries: partial.entries.unwrap_or(defaults.entries),
            line_bytes: partial.line_bytes.unwrap_or(defaults.line_bytes),
            captured_bytes: partial.captured_bytes.unwrap_or(defaults.captured_bytes),
            emitted_bytes: partial.emitted_bytes.unwrap_or(defaults.emitted_bytes),
            runner_seconds: partial.runner_seconds.unwrap_or(defaults.runner_seconds),
            hard_seconds: partial.hard_seconds.unwrap_or(defaults.hard_seconds),
            max_spawns: partial.max_spawns.unwrap_or(defaults.max_spawns),
            mode: partial.mode.unwrap_or(defaults.mode),
        },
    }
}

fn into_parity(partial: Option<PartialParity>, defaults: Parity) -> Parity {
    match partial {
        None => defaults,
        Some(partial) => Parity {
            stabilization_replays: partial
                .stabilization_replays
                .unwrap_or(defaults.stabilization_replays),
            adversarial_cases: partial
                .adversarial_cases
                .unwrap_or(defaults.adversarial_cases),
            minimum_kill_rate: partial
                .minimum_kill_rate
                .unwrap_or(defaults.minimum_kill_rate),
            disclose_masks: partial.disclose_masks.unwrap_or(defaults.disclose_masks),
        },
    }
}

fn into_perf(partial: Option<PartialPerf>, defaults: Perf) -> Perf {
    match partial {
        None => defaults,
        Some(partial) => Perf {
            runs: partial.runs.unwrap_or(defaults.runs),
            preferred_runs: partial.preferred_runs.unwrap_or(defaults.preferred_runs),
            warmup_count: partial.warmup_count.unwrap_or(defaults.warmup_count),
            block_pattern: partial.block_pattern.unwrap_or(defaults.block_pattern),
            alpha: partial.alpha.unwrap_or(defaults.alpha),
            lower_ratio: partial.lower_ratio.unwrap_or(defaults.lower_ratio),
            upper_ratio: partial.upper_ratio.unwrap_or(defaults.upper_ratio),
            hard_upper_ci_ratio: partial
                .hard_upper_ci_ratio
                .unwrap_or(defaults.hard_upper_ci_ratio),
            max_cv: partial.max_cv.unwrap_or(defaults.max_cv),
        },
    }
}

fn into_output(partial: Option<PartialOutput>, defaults: Output) -> Output {
    match partial {
        None => defaults,
        Some(partial) => Output {
            format: partial.format.unwrap_or(defaults.format),
            redact: partial.redact.unwrap_or(defaults.redact),
            posted: partial.posted.unwrap_or(defaults.posted),
        },
    }
}

impl PartialProject {
    fn merge(&mut self, higher: PartialProject) {
        if higher.root.is_some() {
            self.root = higher.root;
        }
        if higher.worktree_relative.is_some() {
            self.worktree_relative = higher.worktree_relative;
        }
        if higher.state_relative.is_some() {
            self.state_relative = higher.state_relative;
        }
    }
}

impl PartialLimits {
    fn merge(&mut self, higher: PartialLimits) {
        if higher.artifact_bytes.is_some() {
            self.artifact_bytes = higher.artifact_bytes;
        }
        if higher.decompressed_bytes.is_some() {
            self.decompressed_bytes = higher.decompressed_bytes;
        }
        if higher.entry_bytes.is_some() {
            self.entry_bytes = higher.entry_bytes;
        }
        if higher.entries.is_some() {
            self.entries = higher.entries;
        }
        if higher.line_bytes.is_some() {
            self.line_bytes = higher.line_bytes;
        }
        if higher.captured_bytes.is_some() {
            self.captured_bytes = higher.captured_bytes;
        }
        if higher.emitted_bytes.is_some() {
            self.emitted_bytes = higher.emitted_bytes;
        }
        if higher.runner_seconds.is_some() {
            self.runner_seconds = higher.runner_seconds;
        }
        if higher.hard_seconds.is_some() {
            self.hard_seconds = higher.hard_seconds;
        }
        if higher.max_spawns.is_some() {
            self.max_spawns = higher.max_spawns;
        }
        if higher.mode.is_some() {
            self.mode = higher.mode;
        }
    }
}

impl PartialParity {
    fn merge(&mut self, higher: PartialParity) {
        if higher.stabilization_replays.is_some() {
            self.stabilization_replays = higher.stabilization_replays;
        }
        if higher.adversarial_cases.is_some() {
            self.adversarial_cases = higher.adversarial_cases;
        }
        if higher.minimum_kill_rate.is_some() {
            self.minimum_kill_rate = higher.minimum_kill_rate;
        }
        if higher.disclose_masks.is_some() {
            self.disclose_masks = higher.disclose_masks;
        }
    }
}

impl PartialPerf {
    fn merge(&mut self, higher: PartialPerf) {
        if higher.runs.is_some() {
            self.runs = higher.runs;
        }
        if higher.preferred_runs.is_some() {
            self.preferred_runs = higher.preferred_runs;
        }
        if higher.warmup_count.is_some() {
            self.warmup_count = higher.warmup_count;
        }
        if higher.block_pattern.is_some() {
            self.block_pattern = higher.block_pattern;
        }
        if higher.alpha.is_some() {
            self.alpha = higher.alpha;
        }
        if higher.lower_ratio.is_some() {
            self.lower_ratio = higher.lower_ratio;
        }
        if higher.upper_ratio.is_some() {
            self.upper_ratio = higher.upper_ratio;
        }
        if higher.hard_upper_ci_ratio.is_some() {
            self.hard_upper_ci_ratio = higher.hard_upper_ci_ratio;
        }
        if higher.max_cv.is_some() {
            self.max_cv = higher.max_cv;
        }
    }
}

impl PartialOutput {
    fn merge(&mut self, higher: PartialOutput) {
        if higher.format.is_some() {
            self.format = higher.format;
        }
        if higher.redact.is_some() {
            self.redact = higher.redact;
        }
        if higher.posted.is_some() {
            self.posted = higher.posted;
        }
    }
}

/// Validate every frozen constant and safety invariant of a resolved config.
impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_str(
            "contractVersion",
            &self.contract_version,
            CONTRACT_VERSION_VALUE,
        )?;
        check_str("project.root", &self.project.root, ".")?;
        validate_relative_path(&self.project.worktree_relative).map_err(|error| {
            ConfigError::InvalidValue {
                field: "project.worktreeRelative".to_owned(),
                reason: error.to_string(),
            }
        })?;
        validate_relative_path(&self.project.state_relative).map_err(|error| {
            ConfigError::InvalidValue {
                field: "project.stateRelative".to_owned(),
                reason: error.to_string(),
            }
        })?;

        check_u64(
            "limits.artifactBytes",
            self.limits.artifact_bytes,
            LIMITS_ARTIFACT_BYTES,
        )?;
        check_u64(
            "limits.decompressedBytes",
            self.limits.decompressed_bytes,
            LIMITS_DECOMPRESSED_BYTES,
        )?;
        check_u64(
            "limits.entryBytes",
            self.limits.entry_bytes,
            LIMITS_ENTRY_BYTES,
        )?;
        check_u32("limits.entries", self.limits.entries, LIMITS_ENTRIES)?;
        check_u32(
            "limits.lineBytes",
            self.limits.line_bytes,
            LIMITS_LINE_BYTES,
        )?;
        check_u64(
            "limits.capturedBytes",
            self.limits.captured_bytes,
            LIMITS_CAPTURED_BYTES,
        )?;
        check_u64(
            "limits.emittedBytes",
            self.limits.emitted_bytes,
            LIMITS_EMITTED_BYTES,
        )?;
        check_u32(
            "limits.runnerSeconds",
            self.limits.runner_seconds,
            LIMITS_RUNNER_SECONDS,
        )?;
        check_u32(
            "limits.hardSeconds",
            self.limits.hard_seconds,
            LIMITS_HARD_SECONDS,
        )?;
        check_u32(
            "limits.maxSpawns",
            self.limits.max_spawns,
            LIMITS_MAX_SPAWNS,
        )?;
        check_str("limits.mode", &self.limits.mode, LIMITS_MODE)?;

        check_u32(
            "parity.stabilizationReplays",
            self.parity.stabilization_replays,
            PARITY_STABILIZATION_REPLAYS,
        )?;
        check_u32(
            "parity.adversarialCases",
            self.parity.adversarial_cases,
            PARITY_ADVERSARIAL_CASES,
        )?;
        check_f64(
            "parity.minimumKillRate",
            self.parity.minimum_kill_rate,
            PARITY_MINIMUM_KILL_RATE,
        )?;
        check_bool(
            "parity.discloseMasks",
            self.parity.disclose_masks,
            PARITY_DISCLOSE_MASKS,
        )?;

        if self.perf.runs < PERF_MIN_RUNS {
            return invalid("perf.runs", format!("must be at least {PERF_MIN_RUNS}"));
        }
        check_u32(
            "perf.preferredRuns",
            self.perf.preferred_runs,
            PERF_PREFERRED_RUNS,
        )?;
        check_u32(
            "perf.warmupCount",
            self.perf.warmup_count,
            PERF_WARMUP_COUNT,
        )?;
        check_str(
            "perf.blockPattern",
            &self.perf.block_pattern,
            PERF_BLOCK_PATTERN,
        )?;
        check_f64("perf.alpha", self.perf.alpha, PERF_ALPHA)?;
        check_f64("perf.lowerRatio", self.perf.lower_ratio, PERF_LOWER_RATIO)?;
        check_f64("perf.upperRatio", self.perf.upper_ratio, PERF_UPPER_RATIO)?;
        check_f64(
            "perf.hardUpperCiRatio",
            self.perf.hard_upper_ci_ratio,
            PERF_HARD_UPPER_CI_RATIO,
        )?;
        check_f64("perf.maxCv", self.perf.max_cv, PERF_MAX_CV)?;

        if self.languages.is_empty() {
            return invalid("languages", "at least one language is required");
        }
        let mut sorted = self.languages.clone();
        sorted.sort();
        sorted.dedup();
        if sorted != self.languages {
            return invalid("languages", "must be unique and lexicographically sorted");
        }

        if !self.output.redact {
            return invalid("output.redact", "redaction cannot be relaxed");
        }
        if self.output.posted {
            return invalid(
                "output.posted",
                "posting cannot be enabled by configuration",
            );
        }
        Ok(())
    }
}

fn invalid<T>(field: &str, reason: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::InvalidValue {
        field: field.to_owned(),
        reason: reason.into(),
    })
}

fn check_str(field: &str, actual: &str, expected: &str) -> Result<(), ConfigError> {
    if actual == expected {
        Ok(())
    } else {
        invalid(field, format!("must be '{expected}'"))
    }
}

fn check_u32(field: &str, actual: u32, expected: u32) -> Result<(), ConfigError> {
    if actual == expected {
        Ok(())
    } else {
        invalid(field, format!("must be {expected}"))
    }
}

fn check_u64(field: &str, actual: u64, expected: u64) -> Result<(), ConfigError> {
    if actual == expected {
        Ok(())
    } else {
        invalid(field, format!("must be {expected}"))
    }
}

fn check_bool(field: &str, actual: bool, expected: bool) -> Result<(), ConfigError> {
    if actual == expected {
        Ok(())
    } else {
        invalid(field, format!("must be {expected}"))
    }
}

fn check_f64(field: &str, actual: f64, expected: f64) -> Result<(), ConfigError> {
    if (actual - expected).abs() < f64::EPSILON {
        Ok(())
    } else {
        invalid(field, format!("must be {expected}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_PROJECT: &str = r#"
        languages = ["javascript"]
        [project]
        worktreeRelative = ".decouple/worktree"
        stateRelative = ".decouple/state"
        [output]
        format = "json"
    "#;

    #[test]
    fn defaults_are_the_floor() {
        let config = resolve(None, None, &[], &CliOverrides::default()).expect("defaults");
        assert_eq!(config.contract_version, CONTRACT_VERSION_VALUE);
        assert_eq!(config.output.format, OutputFormat::Json);
    }

    #[test]
    fn flags_beat_environment_beat_project_beat_user() {
        let user = "languages = [\"python\"]\n[output]\nformat = \"text\"\n";
        let project = "languages = [\"javascript\"]\n[output]\nformat = \"json\"\n";
        let env = [(ENV_FORMAT.to_owned(), "text".to_owned())];
        let flags = CliOverrides {
            languages: Some(vec!["typescript".to_owned()]),
            format: Some("json".to_owned()),
            ..CliOverrides::default()
        };
        let config = resolve(Some(project), Some(user), &env, &flags).expect("resolve");
        assert_eq!(config.languages, vec![Language::TypeScript]);
        assert_eq!(config.output.format, OutputFormat::Json);

        let env_only = resolve(Some(project), Some(user), &env, &CliOverrides::default())
            .expect("env resolve");
        assert_eq!(env_only.output.format, OutputFormat::Text);
        assert_eq!(env_only.languages, vec![Language::JavaScript]);

        let user_only = resolve(None, Some(user), &[], &CliOverrides::default()).expect("user");
        assert_eq!(user_only.languages, vec![Language::Python]);
    }

    #[test]
    fn forbidden_keys_are_rejected() {
        let text = "[output]\nredact = true\nexecutable = 'C:\\Windows\\System32\\cmd.exe'\n";
        assert!(matches!(
            reject_forbidden_keys(text),
            Err(ConfigError::ForbiddenKey { .. })
        ));
    }

    #[test]
    fn forbidden_env_keys_are_rejected() {
        let env = [
            (ENV_ALLOWED[0].to_owned(), "python".to_owned()),
            ("DECOUPLE_ALLOW_SHELL".to_owned(), "true".to_owned()),
        ];
        assert!(matches!(
            parse_environment(&env),
            Err(ConfigError::UnknownEnvironment { .. })
        ));
    }

    #[test]
    fn redaction_and_posting_cannot_be_relaxed() {
        let text = "[output]\nredact = false\nposted = true\n";
        let partial = parse_layer(text, "test").expect("parse");
        let config = partial.into_config();
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidValue { .. })
        ));
        assert!(matches!(
            resolve(Some(text), None, &[], &CliOverrides::default()),
            Err(ConfigError::InvalidValue { .. })
        ));
    }

    #[test]
    fn unknown_toml_fields_are_rejected() {
        let text = "[output]\nformat = \"json\"\nallowShell = true\n";
        assert!(matches!(
            parse_layer(text, "test"),
            Err(ConfigError::ForbiddenKey { .. })
        ));
        let unknown = "[output]\nformat = \"json\"\nunknownField = 1\n";
        assert!(matches!(
            parse_layer(unknown, "test"),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn valid_project_toml_resolves() {
        let config = resolve(Some(VALID_PROJECT), None, &[], &CliOverrides::default())
            .expect("valid project config");
        assert!(config.validate().is_ok());
    }
}

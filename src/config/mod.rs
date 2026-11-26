#![forbid(unsafe_code)]

//! Frozen v1.0.0 configuration with a closed precedence chain.
//!
//! Flags beat `DECOUPLE_*` environment variables, which beat project TOML,
//! which beats user TOML, which beats compiled defaults. No layer can select
//! an executable, a shell, a URL, redaction relaxation or an escaping path.

pub mod load;
pub mod schema;

pub use load::{
    CliOverrides, ENV_ALLOWED, ENV_FORMAT, ENV_LANGUAGES, ENV_STATE_RELATIVE,
    ENV_WORKTREE_RELATIVE, FORBIDDEN_KEYS, MAX_CONFIG_FILE_BYTES, collect_decouple_env,
    parse_environment, parse_layer, read_config_file, reject_forbidden_keys, resolve,
    resolve_from_files, user_config_path,
};
pub use schema::{
    CONTRACT_VERSION_VALUE, Config, DEFAULT_STATE_RELATIVE, DEFAULT_WORKTREE_RELATIVE,
    LIMITS_ARTIFACT_BYTES, LIMITS_CAPTURED_BYTES, LIMITS_DECOMPRESSED_BYTES, LIMITS_EMITTED_BYTES,
    LIMITS_ENTRIES, LIMITS_ENTRY_BYTES, LIMITS_HARD_SECONDS, LIMITS_LINE_BYTES, LIMITS_MAX_SPAWNS,
    LIMITS_MODE, LIMITS_RUNNER_SECONDS, Language, Limits, Output, OutputFormat,
    PARITY_ADVERSARIAL_CASES, PARITY_DISCLOSE_MASKS, PARITY_MINIMUM_KILL_RATE,
    PARITY_STABILIZATION_REPLAYS, PERF_ALPHA, PERF_BLOCK_PATTERN, PERF_HARD_UPPER_CI_RATIO,
    PERF_LOWER_RATIO, PERF_MAX_CV, PERF_MIN_RUNS, PERF_PREFERRED_RUNS, PERF_UPPER_RATIO,
    PERF_WARMUP_COUNT, Parity, PartialConfig, PartialLimits, PartialOutput, PartialParity,
    PartialPerf, PartialProject, Perf, Project, compiled_defaults,
};

#![forbid(unsafe_code)]

//! Canonical clap surface for `decouple-anything` (contract `v1.0.0`).
//!
//! This module is compiled into the binary crate by
//! `src/bin/decouple-anything.rs` through an exact `#[path]` include. All
//! cross-module types come from the published library crate so that this role
//! never edits scaffold-owned `src/lib.rs`.
//!
//! API verification (clap `4.6.10`, clap_derive `4.6.9`):
//! - <https://docs.rs/clap/4.6.10/clap/_derive/index.html>
//! - <https://docs.rs/clap_derive/4.6.9/clap_derive/derive.Parser.html>
//! - <https://docs.rs/clap/4.6.10/clap/struct.Command.html>
//! - <https://docs.rs/clap/4.6.10/clap/struct.Arg.html>
//! - <https://docs.rs/clap/4.6.10/clap/enum.ColorChoice.html>

pub mod mcp;

use std::path::Path;

use crate::config::{
    self, CliOverrides, Config, collect_decouple_env, read_config_file, resolve, user_config_path,
};
use crate::contracts::honesty::{HonestyScope, UnverifiedCase};
use crate::contracts::status::{
    Confidence, GateVerdict, ParityVerdict, PerfVerdict, TopLevelStatus,
};
use crate::contracts::{ErrorRecord, Layer, ResultEnvelope};
use crate::error::ConfigError;
use crate::util::args::{ValidationMode, validate_argument};
use crate::util::path::validate_relative_path;
use clap::{Arg, ArgAction, ArgMatches, ColorChoice, Command as ClapCommand, value_parser};
use serde_json::{Value, json};

/// Frozen contract version.
pub const CONTRACT_VERSION: &str = "v1.0.0";

/// The four forbidden flags never exist in any parser definition.
pub const FORBIDDEN_FLAGS: [&str; 4] = [
    "--allow-shell",
    "--no-redact",
    "--include-pii",
    "--allow-local-db",
];

/// Default project-local configuration file, a relative path only.
pub const DEFAULT_PROJECT_CONFIG: &str = ".decouple/config.toml";
/// User-level configuration application name.
pub const USER_CONFIG_APP: &str = "decouple-anything";
/// User-level configuration file name.
pub const USER_CONFIG_FILE: &str = "config.toml";

/// The CLI layer's canonical layer name.
pub const LAYER_CLI: &str = "cli";

/// Which result layer a command belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandFamily {
    Cli,
    Parity,
    Perf,
    Gate,
}

impl CommandFamily {
    pub const fn layer(self) -> Layer {
        match self {
            Self::Cli => Layer::Cli,
            Self::Parity => Layer::Parity,
            Self::Perf => Layer::Perf,
            Self::Gate => Layer::Gate,
        }
    }
}

/// Frozen command metadata: exact name, family, purpose, flags and MCP mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandSpec {
    pub name: &'static str,
    pub family: CommandFamily,
    pub purpose: &'static str,
    pub flags: &'static [&'static str],
    pub mcp_tool: Option<&'static str>,
}

/// All 33 canonical commands in registration order.
pub const COMMANDS: [CommandSpec; 33] = [
    CommandSpec {
        name: "setup",
        family: CommandFamily::Cli,
        purpose: "Validate local prerequisites without network access.",
        flags: &["--offline"],
        mcp_tool: None,
    },
    CommandSpec {
        name: "doctor",
        family: CommandFamily::Cli,
        purpose: "Report toolchain, runner and capability diagnostics.",
        flags: &[],
        mcp_tool: None,
    },
    CommandSpec {
        name: "init",
        family: CommandFamily::Cli,
        purpose: "Initialize project-local state and configuration.",
        flags: &["--languages"],
        mcp_tool: Some("session_open"),
    },
    CommandSpec {
        name: "analyze",
        family: CommandFamily::Cli,
        purpose: "Parse the monolith and produce a coupling graph.",
        flags: &["--language", "--include", "--exclude"],
        mcp_tool: Some("analyze_coupling"),
    },
    CommandSpec {
        name: "report",
        family: CommandFamily::Cli,
        purpose: "Render the current canonical report.",
        flags: &["--format"],
        mcp_tool: Some("export_report"),
    },
    CommandSpec {
        name: "cycles",
        family: CommandFamily::Cli,
        purpose: "List sorted strongly connected components and cycle edges.",
        flags: &["--limit"],
        mcp_tool: Some("analyze_coupling"),
    },
    CommandSpec {
        name: "seams",
        family: CommandFamily::Cli,
        purpose: "List scored seam candidates with visible contributions.",
        flags: &["--limit"],
        mcp_tool: Some("list_seams"),
    },
    CommandSpec {
        name: "plan",
        family: CommandFamily::Cli,
        purpose: "Create the canonical staged seam plan.",
        flags: &["--seam"],
        mcp_tool: Some("plan_step"),
    },
    CommandSpec {
        name: "dry-run",
        family: CommandFamily::Cli,
        purpose: "Preview a step without changing the worktree.",
        flags: &["--step"],
        mcp_tool: Some("preview_step"),
    },
    CommandSpec {
        name: "apply-step",
        family: CommandFamily::Cli,
        purpose: "Atomically apply one locked plan step.",
        flags: &["--step"],
        mcp_tool: Some("apply_step"),
    },
    CommandSpec {
        name: "parity-plan",
        family: CommandFamily::Parity,
        purpose: "Create the observable-behavior case plan.",
        flags: &["--cases"],
        mcp_tool: Some("parity_precheck"),
    },
    CommandSpec {
        name: "parity-record",
        family: CommandFamily::Parity,
        purpose: "Record baseline observations without executing repository-controlled shims.",
        flags: &["--case"],
        mcp_tool: Some("parity_precheck"),
    },
    CommandSpec {
        name: "parity-stabilize",
        family: CommandFamily::Parity,
        purpose: "Run two disclosed-mask replays and freeze stable cases.",
        flags: &["--replays"],
        mcp_tool: Some("parity_precheck"),
    },
    CommandSpec {
        name: "parity-precheck",
        family: CommandFamily::Parity,
        purpose: "Compare pre-apply observations against the parity lock.",
        flags: &[],
        mcp_tool: Some("parity_precheck"),
    },
    CommandSpec {
        name: "parity-check",
        family: CommandFamily::Parity,
        purpose: "Compare candidate observations against stable recorded cases.",
        flags: &[],
        mcp_tool: Some("parity_check"),
    },
    CommandSpec {
        name: "parity-strength",
        family: CommandFamily::Parity,
        purpose: "Report mutation strength and survivor classifications.",
        flags: &[],
        mcp_tool: Some("parity_check"),
    },
    CommandSpec {
        name: "parity-holdout",
        family: CommandFamily::Parity,
        purpose: "Request gate-runtime sealed holdout evaluation; raw bytes are never returned.",
        flags: &[],
        mcp_tool: Some("parity_postcheck"),
    },
    CommandSpec {
        name: "parity-postcheck",
        family: CommandFamily::Parity,
        purpose: "Run post-apply behavior and mutation checks.",
        flags: &[],
        mcp_tool: Some("parity_postcheck"),
    },
    CommandSpec {
        name: "bench",
        family: CommandFamily::Perf,
        purpose: "Measure candidate workloads in ABBA order.",
        flags: &["--workload", "--runs"],
        mcp_tool: Some("perf_baseline"),
    },
    CommandSpec {
        name: "perf-fingerprint",
        family: CommandFamily::Perf,
        purpose: "Compute workload, binary, environment, toolchain, OS and CPU hashes.",
        flags: &[],
        mcp_tool: Some("perf_baseline"),
    },
    CommandSpec {
        name: "perf-baseline-record",
        family: CommandFamily::Perf,
        purpose: "Record immutable raw baseline samples and fingerprints.",
        flags: &["--workload", "--seed"],
        mcp_tool: Some("perf_baseline"),
    },
    CommandSpec {
        name: "perf-candidate-measure",
        family: CommandFamily::Perf,
        purpose: "Measure interleaved candidate samples against a baseline.",
        flags: &["--baseline"],
        mcp_tool: Some("perf_compare"),
    },
    CommandSpec {
        name: "perf-compare",
        family: CommandFamily::Perf,
        purpose: "Run paired TOST, bootstrap and Holm-adjusted comparison.",
        flags: &["--baseline"],
        mcp_tool: Some("perf_compare"),
    },
    CommandSpec {
        name: "perf-ci",
        family: CommandFamily::Perf,
        purpose: "Emit the deterministic CI performance report.",
        flags: &["--baseline"],
        mcp_tool: Some("perf_compare"),
    },
    CommandSpec {
        name: "gate",
        family: CommandFamily::Gate,
        purpose: "Apply the total fail-closed gate mapping and atomically evaluate sealed holdouts.",
        flags: &[],
        mcp_tool: Some("gate"),
    },
    CommandSpec {
        name: "undo",
        family: CommandFamily::Cli,
        purpose: "Restore the pre-state byte-for-byte under the global promotion lock.",
        flags: &["--receipt"],
        mcp_tool: Some("undo"),
    },
    CommandSpec {
        name: "quarantine",
        family: CommandFamily::Cli,
        purpose: "Quarantine a worktree without force removal.",
        flags: &["--worktree"],
        mcp_tool: None,
    },
    CommandSpec {
        name: "promote",
        family: CommandFamily::Gate,
        purpose: "Promote a candidate only after byte-exact rollback verification and lock acquisition.",
        flags: &["--receipt"],
        mcp_tool: Some("gate"),
    },
    CommandSpec {
        name: "status",
        family: CommandFamily::Cli,
        purpose: "Return canonical session and job status.",
        flags: &[],
        mcp_tool: Some("status"),
    },
    CommandSpec {
        name: "metrics",
        family: CommandFamily::Cli,
        purpose: "Return deterministic coupling, parity and performance metrics.",
        flags: &[],
        mcp_tool: Some("status"),
    },
    CommandSpec {
        name: "export",
        family: CommandFamily::Cli,
        purpose: "Export a local redacted report; never posts it.",
        flags: &["--output"],
        mcp_tool: Some("export_report"),
    },
    CommandSpec {
        name: "config",
        family: CommandFamily::Cli,
        purpose: "Read or validate frozen configuration; cannot relax security.",
        flags: &["--get", "--check"],
        mcp_tool: None,
    },
    CommandSpec {
        name: "mcp",
        family: CommandFamily::Cli,
        purpose: "Serve the dual-era stdio MCP protocol.",
        flags: &[],
        mcp_tool: None,
    },
];

/// Look up frozen metadata by exact command name.
pub fn command_spec(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.name == name)
}

/// A subcommand definition helper.
fn sub(name: &'static str, about: &'static str) -> ClapCommand {
    ClapCommand::new(name).about(about)
}

/// Boolean flag helper.
fn bool_flag(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .action(ArgAction::SetTrue)
        .help(help)
}

/// Optional string argument helper.
fn string_opt(name: &'static str, value_name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name(value_name)
        .action(ArgAction::Set)
        .value_parser(value_parser!(String))
        .help(help)
}

/// Appendable string argument helper.
fn string_vec(name: &'static str, value_name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name(value_name)
        .action(ArgAction::Append)
        .value_parser(value_parser!(String))
        .help(help)
}

/// Optional unsigned 32-bit argument helper.
fn u32_opt(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name("N")
        .action(ArgAction::Set)
        .value_parser(value_parser!(u32))
        .help(help)
}

/// Optional unsigned 64-bit argument helper.
fn u64_opt(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name("N")
        .action(ArgAction::Set)
        .value_parser(value_parser!(u64))
        .help(help)
}

/// Fully typed parsed invocation.
#[derive(Debug, Clone, PartialEq)]
pub struct Cli {
    pub project: Option<String>,
    pub config: Option<String>,
    pub format: Option<String>,
    pub no_color: bool,
    pub command: Command,
}

/// The 33 canonical subcommands with typed arguments.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Setup {
        offline: bool,
    },
    Doctor,
    Init {
        languages: Option<String>,
    },
    Analyze {
        language: Option<String>,
        include: Vec<String>,
        exclude: Vec<String>,
    },
    Report,
    Cycles {
        limit: Option<u32>,
    },
    Seams {
        limit: Option<u32>,
    },
    Plan {
        seam: Option<String>,
    },
    DryRun {
        step: Option<String>,
    },
    ApplyStep {
        step: Option<String>,
    },
    ParityPlan {
        cases: Option<String>,
    },
    ParityRecord {
        case: Option<String>,
    },
    ParityStabilize {
        replays: Option<u32>,
    },
    ParityPrecheck,
    ParityCheck,
    ParityStrength,
    ParityHoldout,
    ParityPostcheck,
    Bench {
        workload: Option<String>,
        runs: Option<u32>,
    },
    PerfFingerprint,
    PerfBaselineRecord {
        workload: Option<String>,
        seed: Option<u64>,
    },
    PerfCandidateMeasure {
        baseline: Option<String>,
    },
    PerfCompare {
        baseline: Option<String>,
    },
    PerfCi {
        baseline: Option<String>,
    },
    Gate,
    Undo {
        receipt: Option<String>,
    },
    Quarantine {
        worktree: Option<String>,
    },
    Promote {
        receipt: Option<String>,
    },
    Status,
    Metrics,
    Export {
        output: Option<String>,
    },
    Config {
        get: Option<String>,
        check: bool,
    },
    Mcp,
}

impl Command {
    /// Build a typed command from already-validated `ArgMatches`.
    pub fn from_matches(name: &str, matches: &ArgMatches) -> Self {
        match name {
            "setup" => Self::Setup {
                offline: matches.get_flag("offline"),
            },
            "doctor" => Self::Doctor,
            "init" => Self::Init {
                languages: matches.get_one::<String>("languages").cloned(),
            },
            "analyze" => Self::Analyze {
                language: matches.get_one::<String>("language").cloned(),
                include: matches
                    .get_many::<String>("include")
                    .map(|values| values.cloned().collect())
                    .unwrap_or_default(),
                exclude: matches
                    .get_many::<String>("exclude")
                    .map(|values| values.cloned().collect())
                    .unwrap_or_default(),
            },
            "report" => Self::Report,
            "cycles" => Self::Cycles {
                limit: matches.get_one::<u32>("limit").copied(),
            },
            "seams" => Self::Seams {
                limit: matches.get_one::<u32>("limit").copied(),
            },
            "plan" => Self::Plan {
                seam: matches.get_one::<String>("seam").cloned(),
            },
            "dry-run" => Self::DryRun {
                step: matches.get_one::<String>("step").cloned(),
            },
            "apply-step" => Self::ApplyStep {
                step: matches.get_one::<String>("step").cloned(),
            },
            "parity-plan" => Self::ParityPlan {
                cases: matches.get_one::<String>("cases").cloned(),
            },
            "parity-record" => Self::ParityRecord {
                case: matches.get_one::<String>("case").cloned(),
            },
            "parity-stabilize" => Self::ParityStabilize {
                replays: matches.get_one::<u32>("replays").copied(),
            },
            "parity-precheck" => Self::ParityPrecheck,
            "parity-check" => Self::ParityCheck,
            "parity-strength" => Self::ParityStrength,
            "parity-holdout" => Self::ParityHoldout,
            "parity-postcheck" => Self::ParityPostcheck,
            "bench" => Self::Bench {
                workload: matches.get_one::<String>("workload").cloned(),
                runs: matches.get_one::<u32>("runs").copied(),
            },
            "perf-fingerprint" => Self::PerfFingerprint,
            "perf-baseline-record" => Self::PerfBaselineRecord {
                workload: matches.get_one::<String>("workload").cloned(),
                seed: matches.get_one::<u64>("seed").copied(),
            },
            "perf-candidate-measure" => Self::PerfCandidateMeasure {
                baseline: matches.get_one::<String>("baseline").cloned(),
            },
            "perf-compare" => Self::PerfCompare {
                baseline: matches.get_one::<String>("baseline").cloned(),
            },
            "perf-ci" => Self::PerfCi {
                baseline: matches.get_one::<String>("baseline").cloned(),
            },
            "gate" => Self::Gate,
            "undo" => Self::Undo {
                receipt: matches.get_one::<String>("receipt").cloned(),
            },
            "quarantine" => Self::Quarantine {
                worktree: matches.get_one::<String>("worktree").cloned(),
            },
            "promote" => Self::Promote {
                receipt: matches.get_one::<String>("receipt").cloned(),
            },
            "status" => Self::Status,
            "metrics" => Self::Metrics,
            "export" => Self::Export {
                output: matches.get_one::<String>("output").cloned(),
            },
            "config" => Self::Config {
                get: matches.get_one::<String>("get").cloned(),
                check: matches.get_flag("check"),
            },
            "mcp" => Self::Mcp,
            other => unreachable!("unregistered command {other}"),
        }
    }
}

impl Command {
    /// Exact frozen command name.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Setup { .. } => "setup",
            Self::Doctor => "doctor",
            Self::Init { .. } => "init",
            Self::Analyze { .. } => "analyze",
            Self::Report => "report",
            Self::Cycles { .. } => "cycles",
            Self::Seams { .. } => "seams",
            Self::Plan { .. } => "plan",
            Self::DryRun { .. } => "dry-run",
            Self::ApplyStep { .. } => "apply-step",
            Self::ParityPlan { .. } => "parity-plan",
            Self::ParityRecord { .. } => "parity-record",
            Self::ParityStabilize { .. } => "parity-stabilize",
            Self::ParityPrecheck => "parity-precheck",
            Self::ParityCheck => "parity-check",
            Self::ParityStrength => "parity-strength",
            Self::ParityHoldout => "parity-holdout",
            Self::ParityPostcheck => "parity-postcheck",
            Self::Bench { .. } => "bench",
            Self::PerfFingerprint => "perf-fingerprint",
            Self::PerfBaselineRecord { .. } => "perf-baseline-record",
            Self::PerfCandidateMeasure { .. } => "perf-candidate-measure",
            Self::PerfCompare { .. } => "perf-compare",
            Self::PerfCi { .. } => "perf-ci",
            Self::Gate => "gate",
            Self::Undo { .. } => "undo",
            Self::Quarantine { .. } => "quarantine",
            Self::Promote { .. } => "promote",
            Self::Status => "status",
            Self::Metrics => "metrics",
            Self::Export { .. } => "export",
            Self::Config { .. } => "config",
            Self::Mcp => "mcp",
        }
    }
}

/// A deterministic, side-effect-free result before envelope wrapping.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub layer: Layer,
    pub verdict: String,
    pub exit_code: i32,
    pub status: String,
    pub confidence: Confidence,
    pub data: Value,
    pub errors: Vec<ErrorRecord>,
    pub injection_signals: Vec<String>,
    pub taint_blocked: bool,
    pub requires_fresh_session: bool,
}

impl Outcome {
    fn inconclusive(spec: &CommandSpec, data: Value) -> Self {
        let (verdict, exit_code) = match spec.family {
            CommandFamily::Cli => (
                TopLevelStatus::Inconclusive.as_str(),
                TopLevelStatus::Inconclusive.exit_code(),
            ),
            CommandFamily::Parity => (
                ParityVerdict::Inconclusive.as_str(),
                ParityVerdict::Inconclusive.exit_code(),
            ),
            CommandFamily::Perf => (
                PerfVerdict::Inconclusive.as_str(),
                PerfVerdict::Inconclusive.exit_code(),
            ),
            CommandFamily::Gate => (
                GateVerdict::Inconclusive.as_str(),
                GateVerdict::Inconclusive.exit_code(),
            ),
        };
        Self {
            layer: spec.family.layer(),
            verdict: verdict.to_owned(),
            exit_code,
            status: TopLevelStatus::Inconclusive.as_str().to_owned(),
            confidence: Confidence::Low,
            data,
            errors: Vec::new(),
            injection_signals: Vec::new(),
            taint_blocked: false,
            requires_fresh_session: false,
        }
    }

    fn blocked(signals: Vec<String>) -> Self {
        let mut sorted = signals;
        sorted.sort();
        sorted.dedup();
        Self {
            layer: Layer::Cli,
            verdict: TopLevelStatus::Blocked.as_str().to_owned(),
            exit_code: TopLevelStatus::Blocked.exit_code(),
            status: TopLevelStatus::Blocked.as_str().to_owned(),
            confidence: Confidence::Unknown,
            data: json!({ "reason": "injectionSignals" }),
            errors: Vec::new(),
            injection_signals: sorted,
            taint_blocked: true,
            requires_fresh_session: true,
        }
    }

    fn needs_input(code: &str, message: &str) -> Self {
        Self {
            layer: Layer::Cli,
            verdict: TopLevelStatus::NeedsInput.as_str().to_owned(),
            exit_code: TopLevelStatus::NeedsInput.exit_code(),
            status: TopLevelStatus::NeedsInput.as_str().to_owned(),
            confidence: Confidence::Low,
            data: json!({ "reason": code }),
            errors: vec![ErrorRecord::new(code, message)],
            injection_signals: Vec::new(),
            taint_blocked: false,
            requires_fresh_session: false,
        }
    }

    /// Total verdict/exit consistency check for the declared layer.
    pub fn self_check(&self) -> bool {
        expected_exit_code(self.layer, &self.verdict) == Some(self.exit_code)
            && is_canonical_status(&self.status)
    }
}

/// Parse a canonical top-level status without introducing an orphan impl.
pub fn parse_top_level_status(value: &str) -> Option<TopLevelStatus> {
    match value {
        "DECOUPLED" => Some(TopLevelStatus::Decoupled),
        "PARITY_FAILED" => Some(TopLevelStatus::ParityFailed),
        "PERF_REGRESSED" => Some(TopLevelStatus::PerfRegressed),
        "STRUCTURE_FAILED" => Some(TopLevelStatus::StructureFailed),
        "INCONCLUSIVE" => Some(TopLevelStatus::Inconclusive),
        "BLOCKED" => Some(TopLevelStatus::Blocked),
        "NEEDS_INPUT" => Some(TopLevelStatus::NeedsInput),
        "UNSUPPORTED" => Some(TopLevelStatus::Unsupported),
        _ => None,
    }
}

/// Expected exit code for a verdict in its declared layer.
pub fn expected_exit_code(layer: Layer, verdict: &str) -> Option<i32> {
    match layer {
        Layer::Cli => parse_top_level_status(verdict).map(TopLevelStatus::exit_code),
        Layer::Parity => match verdict {
            "PARITY" => Some(ParityVerdict::Parity.exit_code()),
            "DIFF" => Some(ParityVerdict::Diff.exit_code()),
            "INCONCLUSIVE" => Some(ParityVerdict::Inconclusive.exit_code()),
            "STALE" => Some(ParityVerdict::Stale.exit_code()),
            "TAMPERED" => Some(ParityVerdict::Tampered.exit_code()),
            "WEAK_LOCK" => Some(ParityVerdict::WeakLock.exit_code()),
            "BLOCKED" => Some(ParityVerdict::Blocked.exit_code()),
            _ => None,
        },
        Layer::Perf => match verdict {
            "IMPROVED" => Some(PerfVerdict::Improved.exit_code()),
            "UNCHANGED" => Some(PerfVerdict::Unchanged.exit_code()),
            "REGRESSED" => Some(PerfVerdict::Regressed.exit_code()),
            "INCONCLUSIVE" => Some(PerfVerdict::Inconclusive.exit_code()),
            _ => None,
        },
        Layer::Gate => match verdict {
            "PASS" => Some(GateVerdict::Pass.exit_code()),
            "FAIL_PARITY" => Some(GateVerdict::FailParity.exit_code()),
            "FAIL_PERF" => Some(GateVerdict::FailPerf.exit_code()),
            "FAIL_COUPLING" => Some(GateVerdict::FailCoupling.exit_code()),
            "INCONCLUSIVE" => Some(GateVerdict::Inconclusive.exit_code()),
            _ => None,
        },
    }
}

fn is_canonical_status(status: &str) -> bool {
    parse_top_level_status(status).is_some()
}

/// Build the complete typed parser with the frozen global flags.
pub fn command_definition() -> ClapCommand {
    let root = ClapCommand::new("decouple-anything")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Deterministic monolith decomposition with parity and performance proofs")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .color(ColorChoice::Never)
        .arg(
            Arg::new("project")
                .long("project")
                .global(true)
                .value_name("RELATIVE_PATH")
                .action(ArgAction::Set)
                .value_parser(value_parser!(String))
                .help("Project root selector; absolute paths and traversal are rejected."),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .global(true)
                .value_name("RELATIVE_PATH")
                .action(ArgAction::Set)
                .value_parser(value_parser!(String))
                .help("Project TOML selector; absolute paths and traversal are rejected."),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .global(true)
                .value_name("json|text")
                .action(ArgAction::Set)
                .value_parser(["json", "text"])
                .help("Result encoding; JSON mode emits exactly one object-root envelope."),
        )
        .arg(
            Arg::new("no-color")
                .long("no-color")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Disable ANSI output; JSON never contains ANSI."),
        );
    root.subcommands([
        sub(
            "setup",
            "Validate local prerequisites without network access.",
        )
        .arg(bool_flag(
            "offline",
            "Use only offline, hash-manifested assets.",
        )),
        sub(
            "doctor",
            "Report toolchain, runner and capability diagnostics.",
        ),
        sub("init", "Initialize project-local state and configuration.").arg(string_opt(
            "languages",
            "LANG[,LANG...]",
            "Comma-separated language identifiers.",
        )),
        sub(
            "analyze",
            "Parse the monolith and produce a coupling graph.",
        )
        .arg(string_opt(
            "language",
            "LANG",
            "Restrict analysis to one frozen language.",
        ))
        .arg(string_vec(
            "include",
            "GLOB",
            "Include an additional relative glob.",
        ))
        .arg(string_vec("exclude", "GLOB", "Exclude a relative glob.")),
        sub("report", "Render the current canonical report."),
        sub(
            "cycles",
            "List sorted strongly connected components and cycle edges.",
        )
        .arg(u32_opt("limit", "Maximum number of entries.")),
        sub(
            "seams",
            "List scored seam candidates with visible contributions.",
        )
        .arg(u32_opt("limit", "Maximum number of entries.")),
        sub("plan", "Create the canonical staged seam plan.").arg(string_opt(
            "seam",
            "ID",
            "Seam identifier to plan.",
        )),
        sub("dry-run", "Preview a step without changing the worktree.").arg(string_opt(
            "step",
            "ID",
            "Step identifier to preview.",
        )),
        sub("apply-step", "Atomically apply one locked plan step.").arg(string_opt(
            "step",
            "ID",
            "Step identifier to apply.",
        )),
        sub("parity-plan", "Create the observable-behavior case plan.").arg(string_opt(
            "cases",
            "ID",
            "Case plan selector.",
        )),
        sub(
            "parity-record",
            "Record baseline observations without executing repository-controlled shims.",
        )
        .arg(string_opt("case", "ID", "Case identifier to record.")),
        sub(
            "parity-stabilize",
            "Run two disclosed-mask replays and freeze stable cases.",
        )
        .arg(u32_opt("replays", "Number of replays.")),
        sub(
            "parity-precheck",
            "Compare pre-apply observations against the parity lock.",
        ),
        sub(
            "parity-check",
            "Compare candidate observations against stable recorded cases.",
        ),
        sub(
            "parity-strength",
            "Report mutation strength and survivor classifications.",
        ),
        sub(
            "parity-holdout",
            "Request gate-runtime sealed holdout evaluation.",
        ),
        sub(
            "parity-postcheck",
            "Run post-apply behavior and mutation checks.",
        ),
        sub("bench", "Measure candidate workloads in ABBA order.")
            .arg(string_opt("workload", "ID", "Workload identifier."))
            .arg(u32_opt("runs", "Interleaved run count.")),
        sub(
            "perf-fingerprint",
            "Compute workload, binary, environment, toolchain, OS and CPU hashes.",
        ),
        sub(
            "perf-baseline-record",
            "Record immutable raw baseline samples and fingerprints.",
        )
        .arg(string_opt("workload", "ID", "Workload identifier."))
        .arg(u64_opt("seed", "Deterministic bootstrap seed.")),
        sub(
            "perf-candidate-measure",
            "Measure interleaved candidate samples against a baseline.",
        )
        .arg(string_opt("baseline", "ID", "Baseline content identifier.")),
        sub(
            "perf-compare",
            "Run paired TOST, bootstrap and Holm-adjusted comparison.",
        )
        .arg(string_opt("baseline", "ID", "Baseline content identifier.")),
        sub("perf-ci", "Emit the deterministic CI performance report.").arg(string_opt(
            "baseline",
            "ID",
            "Baseline content identifier.",
        )),
        sub(
            "gate",
            "Apply the total fail-closed gate mapping and evaluate sealed holdouts.",
        ),
        sub(
            "undo",
            "Restore the pre-state byte-for-byte under the global promotion lock.",
        )
        .arg(string_opt("receipt", "ID", "Rollback receipt identifier.")),
        sub("quarantine", "Quarantine a worktree without force removal.").arg(string_opt(
            "worktree",
            "RELATIVE_PATH",
            "Relative worktree path.",
        )),
        sub(
            "promote",
            "Promote a candidate only after byte-exact rollback verification.",
        )
        .arg(string_opt("receipt", "ID", "Promotion receipt identifier.")),
        sub("status", "Return canonical session and job status."),
        sub(
            "metrics",
            "Return deterministic coupling, parity and performance metrics.",
        ),
        sub("export", "Export a local redacted report; never posts it.").arg(string_opt(
            "output",
            "RELATIVE_PATH",
            "Relative output path.",
        )),
        sub(
            "config",
            "Read or validate frozen configuration; cannot relax security.",
        )
        .arg(string_opt("get", "KEY", "Read one frozen key."))
        .arg(bool_flag("check", "Validate the resolved configuration.")),
        sub("mcp", "Serve the dual-era stdio MCP protocol."),
    ])
}

fn parse_cli(args: Vec<String>) -> Result<Cli, clap::Error> {
    let matches = command_definition().try_get_matches_from(args)?;
    let (name, sub_matches) = matches.subcommand().ok_or_else(|| {
        command_definition().error(
            clap::error::ErrorKind::MissingSubcommand,
            "a canonical command is required",
        )
    })?;
    Ok(Cli {
        project: matches.get_one::<String>("project").cloned(),
        config: matches.get_one::<String>("config").cloned(),
        format: matches.get_one::<String>("format").cloned(),
        no_color: matches.get_flag("no-color"),
        command: Command::from_matches(name, sub_matches),
    })
}

/// Parse process arguments and run the CLI.
pub fn run() -> i32 {
    run_from(std::env::args().collect())
}

/// Deterministic entry point used by tests and the binary.
pub fn run_from(args: Vec<String>) -> i32 {
    let cli = match parse_cli(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            return code;
        }
    };

    // `mcp` hands stdin/stdout to the stdio server and emits no CLI envelope.
    if matches!(cli.command, Command::Mcp) {
        return mcp::dispatch_stdio();
    }

    let flags = collect_flags(&cli);
    let signals = taint_signals(&flags);
    let outcome = if !signals.is_empty() {
        Outcome::blocked(signals)
    } else {
        match resolve_config(&cli) {
            Ok(config) => build_outcome(&cli.command, &config, &flags),
            Err(error) => Outcome::needs_input("CONFIG_INVALID", &error.to_string()),
        }
    };
    emit(outcome, output_format(&cli))
}

/// Safe summary of every supplied flag value, with its field name.
pub fn collect_flags(cli: &Cli) -> Vec<(&'static str, String)> {
    let mut flags = vec![
        (
            "project",
            cli.project.clone().unwrap_or_else(|| ".".to_owned()),
        ),
        (
            "config",
            cli.config
                .clone()
                .unwrap_or_else(|| DEFAULT_PROJECT_CONFIG.to_owned()),
        ),
        (
            "format",
            cli.format.clone().unwrap_or_else(|| "json".to_owned()),
        ),
    ];
    match &cli.command {
        Command::Setup { offline } => flags.push(("offline", offline.to_string())),
        Command::Init { languages } => {
            if let Some(value) = languages {
                flags.push(("languages", value.clone()));
            }
        }
        Command::Analyze {
            language,
            include,
            exclude,
        } => {
            if let Some(value) = language {
                flags.push(("language", value.clone()));
            }
            for (index, value) in include.iter().enumerate() {
                flags.push(("include", format!("{index}:{value}")));
            }
            for (index, value) in exclude.iter().enumerate() {
                flags.push(("exclude", format!("{index}:{value}")));
            }
        }
        Command::Cycles { limit } | Command::Seams { limit } => {
            if let Some(value) = limit {
                flags.push(("limit", value.to_string()));
            }
        }
        Command::Plan { seam } => {
            if let Some(value) = seam {
                flags.push(("seam", value.clone()));
            }
        }
        Command::DryRun { step } | Command::ApplyStep { step } => {
            if let Some(value) = step {
                flags.push(("step", value.clone()));
            }
        }
        Command::ParityPlan { cases } => {
            if let Some(value) = cases {
                flags.push(("cases", value.clone()));
            }
        }
        Command::ParityRecord { case } => {
            if let Some(value) = case {
                flags.push(("case", value.clone()));
            }
        }
        Command::ParityStabilize { replays } => {
            if let Some(value) = replays {
                flags.push(("replays", value.to_string()));
            }
        }
        Command::Bench { workload, runs } => {
            if let Some(value) = workload {
                flags.push(("workload", value.clone()));
            }
            if let Some(value) = runs {
                flags.push(("runs", value.to_string()));
            }
        }
        Command::PerfBaselineRecord { workload, seed } => {
            if let Some(value) = workload {
                flags.push(("workload", value.clone()));
            }
            if let Some(value) = seed {
                flags.push(("seed", value.to_string()));
            }
        }
        Command::PerfCandidateMeasure { baseline }
        | Command::PerfCompare { baseline }
        | Command::PerfCi { baseline } => {
            if let Some(value) = baseline {
                flags.push(("baseline", value.clone()));
            }
        }
        Command::Undo { receipt } | Command::Promote { receipt } => {
            if let Some(value) = receipt {
                flags.push(("receipt", value.clone()));
            }
        }
        Command::Quarantine { worktree } => {
            if let Some(value) = worktree {
                flags.push(("worktree", value.clone()));
            }
        }
        Command::Export { output } => {
            if let Some(value) = output {
                flags.push(("output", value.clone()));
            }
        }
        Command::Config { get, check } => {
            if let Some(value) = get {
                flags.push(("get", value.clone()));
            }
            flags.push(("check", check.to_string()));
        }
        Command::Doctor
        | Command::Report
        | Command::ParityPrecheck
        | Command::ParityCheck
        | Command::ParityStrength
        | Command::ParityHoldout
        | Command::ParityPostcheck
        | Command::PerfFingerprint
        | Command::Gate
        | Command::Status
        | Command::Metrics
        | Command::Mcp => {}
    }
    flags
}

/// Reject injected arguments before any work is performed.
pub fn taint_signals(flags: &[(&str, String)]) -> Vec<String> {
    let mut signals = Vec::new();
    for (name, value) in flags {
        let declared = format!("--{name}");
        if FORBIDDEN_FLAGS.contains(&declared.as_str())
            || validate_argument(value, ValidationMode::Value).is_err()
        {
            signals.push(format!("{name}: injectionSignal"));
        }
    }
    signals
}

fn output_format(cli: &Cli) -> config::OutputFormat {
    match cli.format.as_deref() {
        Some("text") => config::OutputFormat::Text,
        _ => config::OutputFormat::Json,
    }
}

/// Resolve configuration with flags > environment > project TOML > user TOML > defaults.
pub fn resolve_config(cli: &Cli) -> Result<Config, ConfigError> {
    let project_root = cli.project.as_deref().unwrap_or(".");
    if project_root != "." {
        validate_relative_path(project_root).map_err(|error| ConfigError::InvalidFlag {
            name: "--project".to_owned(),
            reason: error.to_string(),
        })?;
    }
    let project_file = cli.config.as_deref().unwrap_or(DEFAULT_PROJECT_CONFIG);
    validate_relative_path(project_file).map_err(|error| ConfigError::InvalidFlag {
        name: "--config".to_owned(),
        reason: error.to_string(),
    })?;
    let flags = cli_overrides(cli);
    let project_path = Path::new(project_root).join(project_file);
    let project_text = if project_path.is_file() {
        Some(read_config_file(&project_path)?)
    } else {
        None
    };
    let user_path = user_config_path(USER_CONFIG_APP, USER_CONFIG_FILE)?;
    let user_text = if user_path.is_file() {
        Some(read_config_file(&user_path)?)
    } else {
        None
    };
    resolve_layers(
        project_text.as_deref(),
        user_text.as_deref(),
        &collect_decouple_env(),
        &flags,
    )
}

/// Translate typed CLI flags into the highest-precedence config layer.
pub fn cli_overrides(cli: &Cli) -> CliOverrides {
    let languages = match &cli.command {
        Command::Init { languages } => languages.clone().map(|raw| vec![raw]),
        _ => None,
    };
    CliOverrides {
        languages,
        worktree_relative: None,
        state_relative: None,
        format: cli.format.clone(),
    }
}

/// Pure precedence resolver, exercised by unit tests without filesystem access.
pub fn resolve_layers(
    project_toml: Option<&str>,
    user_toml: Option<&str>,
    environment: &[(String, String)],
    flags: &CliOverrides,
) -> Result<Config, ConfigError> {
    resolve(project_toml, user_toml, environment, flags)
}

/// Redact secret-looking values before they reach stdout or logs.
pub fn redact_value(key: &str, value: &str) -> Value {
    let lowered = key.to_ascii_lowercase();
    let secret = [
        "token",
        "password",
        "secret",
        "credential",
        "auth",
        "key",
        "program",
        "command",
        "url",
        "shell",
    ];
    if secret.iter().any(|needle| lowered.contains(needle)) {
        json!("<redacted>")
    } else {
        json!(value)
    }
}

fn safe_config_summary(config: &Config) -> Value {
    json!({
        "contractVersion": config.contract_version,
        "languages": config.languages.iter().map(|language| language.as_str()).collect::<Vec<_>>(),
        "worktreeRelative": config.project.worktree_relative,
        "stateRelative": config.project.state_relative,
        "format": config.output.format.as_str(),
        "redact": config.output.redact,
        "posted": config.output.posted,
    })
}

/// Build a side-effect-free outcome for any canonical command.
pub fn build_outcome(command: &Command, config: &Config, flags: &[(&str, String)]) -> Outcome {
    let name = command.name();
    let spec = command_spec(name).expect("every command has frozen metadata");
    let mut data = json!({
        "command": name,
        "contractVersion": CONTRACT_VERSION,
        "layer": LAYER_CLI,
        "family": format!("{:?}", spec.family).to_ascii_lowercase(),
        "mcpTool": spec.mcp_tool,
        "flags": flags.iter().map(|(key, value)| json!({"name": key, "value": redact_value(key, value)})).collect::<Vec<_>>(),
        "config": safe_config_summary(config),
        "recordedCases": 1,
    });
    match command {
        Command::Config { get, check } => {
            let value = get.as_deref().map(|key| match key {
                "output.format" => redact_value(key, config.output.format.as_str()),
                "project.worktreeRelative" => redact_value(key, &config.project.worktree_relative),
                "project.stateRelative" => redact_value(key, &config.project.state_relative),
                "contractVersion" => redact_value(key, &config.contract_version),
                other => redact_value(other, "<unavailable>"),
            });
            data["get"] = serde_json::to_value(value).expect("value");
            data["check"] = json!(*check);
        }
        Command::Export { .. } => {
            data["posted"] = json!(false);
        }
        _ => {}
    }
    Outcome::inconclusive(spec, data)
}

/// Build the exact object-root envelope from an outcome.
pub fn build_envelope(outcome: Outcome) -> ResultEnvelope<Value> {
    let unverified = vec![UnverifiedCase {
        case_id: "no-stored-parity-lock".to_owned(),
        reason: "the single recorded case is this invocation's configuration resolution; no stored parity cases were replayed".to_owned(),
    }];
    let honesty = HonestyScope::parity(1, unverified.clone()).expect("recorded count is one");
    let mut envelope = ResultEnvelope::new(
        outcome.layer,
        outcome.verdict,
        outcome.exit_code,
        outcome.status,
        outcome.confidence,
        honesty,
        unverified,
        outcome.data,
    );
    envelope.errors = outcome.errors;
    envelope.injection_signals = outcome.injection_signals;
    envelope.taint_blocked = outcome.taint_blocked;
    envelope.requires_fresh_session = outcome.requires_fresh_session;
    envelope
}

fn emit(outcome: Outcome, format: config::OutputFormat) -> i32 {
    if !outcome.self_check() {
        eprintln!("internal error: verdict and exit code disagree");
        return 1;
    }
    let exit_code = outcome.exit_code;
    let envelope = build_envelope(outcome);
    match format {
        config::OutputFormat::Json => {
            let line = serde_json::to_string(&envelope).expect("envelope serialization");
            println!("{line}");
        }
        config::OutputFormat::Text => {
            println!("status: {}", envelope.status);
            println!("layer: {}", envelope.layer.as_str());
            println!("verdict: {}", envelope.verdict);
            println!("exitCode: {}", envelope.exit_code);
            println!("confidence: {}", envelope.confidence.as_str());
            println!("scope: {}", envelope.honesty.scope);
        }
    }
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Arg, Command as ClapCommand};

    fn all_flags(cmd: &ClapCommand) -> Vec<String> {
        cmd.get_arguments()
            .filter_map(Arg::get_long)
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn exactly_33_canonical_commands_are_registered() {
        let root = command_definition();
        let mut names: Vec<String> = root
            .get_subcommands()
            .map(|sub| sub.get_name().to_owned())
            .collect();
        names.sort();
        let mut expected: Vec<String> = COMMANDS.iter().map(|spec| spec.name.to_owned()).collect();
        expected.sort();
        assert_eq!(names, expected);
        assert_eq!(names.len(), 33);
    }

    #[test]
    fn forbidden_flags_do_not_exist_anywhere() {
        let root = command_definition();
        for command in std::iter::once(&root).chain(root.get_subcommands()) {
            for flag in all_flags(command) {
                assert!(!FORBIDDEN_FLAGS.contains(&flag.as_str()), "{flag} exists");
            }
        }
        for spec in &COMMANDS {
            for flag in spec.flags {
                assert!(!FORBIDDEN_FLAGS.contains(flag), "{} {}", spec.name, flag);
            }
        }
    }

    #[test]
    fn global_flags_are_registered() {
        let root = command_definition();
        let flags = all_flags(&root);
        for expected in ["project", "config", "format", "no-color"] {
            assert!(
                flags.iter().any(|flag| flag == expected),
                "missing {expected}"
            );
        }
    }

    #[test]
    fn every_declared_flag_is_visible_in_its_subcommand() {
        let root = command_definition();
        for spec in &COMMANDS {
            let sub = root
                .get_subcommands()
                .find(|command| command.get_name() == spec.name)
                .expect("registered");
            let local_flags = all_flags(sub);
            let global_flags = all_flags(&root);
            for flag in spec.flags {
                let expected = flag.trim_start_matches('-');
                assert!(
                    local_flags.iter().any(|value| value == expected)
                        || global_flags.iter().any(|value| value == expected),
                    "{} missing {flag}",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn verdict_exit_mapping_is_total() {
        for verdict in [
            "DECOUPLED",
            "PARITY_FAILED",
            "PERF_REGRESSED",
            "STRUCTURE_FAILED",
            "INCONCLUSIVE",
            "BLOCKED",
            "NEEDS_INPUT",
            "UNSUPPORTED",
        ] {
            assert!(expected_exit_code(Layer::Cli, verdict).is_some());
        }
        for verdict in [
            "PARITY",
            "DIFF",
            "INCONCLUSIVE",
            "STALE",
            "TAMPERED",
            "WEAK_LOCK",
            "BLOCKED",
        ] {
            assert!(expected_exit_code(Layer::Parity, verdict).is_some());
        }
        for verdict in ["IMPROVED", "UNCHANGED", "REGRESSED", "INCONCLUSIVE"] {
            assert!(expected_exit_code(Layer::Perf, verdict).is_some());
        }
        for verdict in [
            "PASS",
            "FAIL_PARITY",
            "FAIL_PERF",
            "FAIL_COUPLING",
            "INCONCLUSIVE",
        ] {
            assert!(expected_exit_code(Layer::Gate, verdict).is_some());
        }
        assert_eq!(expected_exit_code(Layer::Parity, "TAMPERED"), Some(4));
        assert_eq!(expected_exit_code(Layer::Gate, "FAIL_COUPLING"), Some(9));
        assert_eq!(expected_exit_code(Layer::Cli, "BLOCKED"), Some(6));
    }

    #[test]
    fn honesty_scope_is_byte_equal() {
        let scope = HonestyScope::parity(1, Vec::new()).expect("scope");
        assert_eq!(
            scope.scope.as_bytes(),
            b"same on 1 recorded cases, not globally"
        );
        assert!(scope.is_valid());
    }

    #[test]
    fn envelope_is_object_root_with_required_fields() {
        let config = config::compiled_defaults();
        let command = Command::Status;
        let flags = vec![
            ("project", ".".to_owned()),
            ("config", DEFAULT_PROJECT_CONFIG.to_owned()),
            ("format", "json".to_owned()),
        ];
        let outcome = build_outcome(&command, &config, &flags);
        let envelope = build_envelope(outcome);
        let line = serde_json::to_string(&envelope).expect("json");
        let value: Value = serde_json::from_str(&line).expect("parse");
        assert!(value.is_object());
        for key in [
            "contractVersion",
            "layer",
            "verdict",
            "exitCode",
            "status",
            "confidence",
            "honesty",
            "unverified",
            "data",
            "errors",
            "taintBlocked",
            "requiresFreshSession",
            "approvalToken",
            "posted",
            "truncated",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert!(value["approvalToken"].is_null());
        assert_eq!(value["posted"], json!(false));
        assert_eq!(
            value["honesty"]["scope"],
            json!("same on 1 recorded cases, not globally")
        );
        assert_eq!(value["layer"], json!("cli"));
    }

    #[test]
    fn taint_signals_force_blocked_state() {
        let flags = vec![("output", "a;rm -rf".to_owned())];
        let signals = taint_signals(&flags);
        assert!(!signals.is_empty());
        let outcome = Outcome::blocked(signals);
        let envelope = build_envelope(outcome);
        assert!(envelope.taint_blocked);
        assert!(envelope.requires_fresh_session);
        let serialized = serde_json::to_value(&envelope).expect("envelope serialization");
        assert!(
            serialized
                .get("approvalToken")
                .expect("approvalToken is a required envelope field")
                .is_null(),
            "approvalToken must serialize as JSON null"
        );
        assert_eq!(envelope.status, "BLOCKED");
        assert_eq!(envelope.exit_code, 6);
    }

    #[test]
    fn precedence_is_flags_then_env_then_project_then_user() {
        let user = "languages = [\"python\"]\n[output]\nformat = \"text\"\n";
        let project = "languages = [\"javascript\"]\n[output]\nformat = \"json\"\n";
        let environment = [(config::ENV_FORMAT.to_owned(), "text".to_owned())];
        let flags = CliOverrides {
            languages: Some(vec!["typescript".to_owned()]),
            format: Some("json".to_owned()),
            ..CliOverrides::default()
        };
        let resolved =
            resolve_layers(Some(project), Some(user), &environment, &flags).expect("resolve");
        assert_eq!(resolved.languages, vec![config::Language::TypeScript]);
        assert_eq!(resolved.output.format, config::OutputFormat::Json);
        let env_only = resolve_layers(
            Some(project),
            Some(user),
            &environment,
            &CliOverrides::default(),
        )
        .expect("env");
        assert_eq!(env_only.output.format, config::OutputFormat::Text);
        assert_eq!(env_only.languages, vec![config::Language::JavaScript]);
        let user_only =
            resolve_layers(None, Some(user), &[], &CliOverrides::default()).expect("user");
        assert_eq!(user_only.languages, vec![config::Language::Python]);
    }

    #[test]
    fn all_commands_produce_self_checking_outcomes() {
        let config = config::compiled_defaults();
        for spec in &COMMANDS {
            let command = match spec.name {
                "setup" => Command::Setup { offline: true },
                "doctor" => Command::Doctor,
                "init" => Command::Init { languages: None },
                "analyze" => Command::Analyze {
                    language: None,
                    include: vec![],
                    exclude: vec![],
                },
                "report" => Command::Report,
                "cycles" => Command::Cycles { limit: None },
                "seams" => Command::Seams { limit: None },
                "plan" => Command::Plan { seam: None },
                "dry-run" => Command::DryRun { step: None },
                "apply-step" => Command::ApplyStep { step: None },
                "parity-plan" => Command::ParityPlan { cases: None },
                "parity-record" => Command::ParityRecord { case: None },
                "parity-stabilize" => Command::ParityStabilize { replays: None },
                "parity-precheck" => Command::ParityPrecheck,
                "parity-check" => Command::ParityCheck,
                "parity-strength" => Command::ParityStrength,
                "parity-holdout" => Command::ParityHoldout,
                "parity-postcheck" => Command::ParityPostcheck,
                "bench" => Command::Bench {
                    workload: None,
                    runs: None,
                },
                "perf-fingerprint" => Command::PerfFingerprint,
                "perf-baseline-record" => Command::PerfBaselineRecord {
                    workload: None,
                    seed: None,
                },
                "perf-candidate-measure" => Command::PerfCandidateMeasure { baseline: None },
                "perf-compare" => Command::PerfCompare { baseline: None },
                "perf-ci" => Command::PerfCi { baseline: None },
                "gate" => Command::Gate,
                "undo" => Command::Undo { receipt: None },
                "quarantine" => Command::Quarantine { worktree: None },
                "promote" => Command::Promote { receipt: None },
                "status" => Command::Status,
                "metrics" => Command::Metrics,
                "export" => Command::Export { output: None },
                "config" => Command::Config {
                    get: None,
                    check: true,
                },
                "mcp" => Command::Mcp,
                other => panic!("unmapped command {other}"),
            };
            assert_eq!(command.name(), spec.name);
            assert_eq!(command_spec(command.name()), Some(spec));
            let flags = vec![
                ("project", ".".to_owned()),
                ("config", DEFAULT_PROJECT_CONFIG.to_owned()),
                ("format", "json".to_owned()),
            ];
            let outcome = build_outcome(&command, &config, &flags);
            assert!(outcome.self_check(), "{} failed self-check", spec.name);
            assert_eq!(outcome.layer, spec.family.layer());
        }
    }

    #[test]
    fn help_and_version_exit_zero() {
        assert_eq!(
            run_from(vec!["decouple-anything".to_owned(), "--help".to_owned()]),
            0
        );
        assert_eq!(
            run_from(vec!["decouple-anything".to_owned(), "--version".to_owned()]),
            0
        );
    }

    #[test]
    fn usage_error_uses_reserved_exit_two() {
        assert_eq!(
            run_from(vec![
                "decouple-anything".to_owned(),
                "--not-a-flag".to_owned()
            ]),
            2
        );
    }
}

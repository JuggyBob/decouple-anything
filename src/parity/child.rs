#![forbid(unsafe_code)]

//! Contained child execution.
//!
//! Target code is never interpreted on the verifier path. A replay invokes a
//! tool-owned, hash-manifested shim as a disposable child through the frozen
//! security runner: absolute allowlisted program, argv-only grammar, cleared
//! environment, watchdog kill/reap and capped output. Observed bytes are
//! redacted before they become content identifiers.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::contracts::hash_chain::ContentId;
use crate::parity::error::ParityError;
use crate::parity::lock::content_id_for;
use crate::parity::shim::reject_repository_controlled;
use crate::security::process::run;
use crate::security::redaction::redact;
use crate::security::{Argument, FixedEnv, Program, SpawnBudget};

/// Flags a tool-owned shim may receive. Nothing else is accepted as an option.
pub const PERMITTED_FLAGS: [&str; 4] = ["--case", "--seed", "--replay", "--mask"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTrace {
    pub stdout_content_id: ContentId,
    pub stderr_content_id: ContentId,
    pub exit_code: i32,
    pub redacted: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct ContainedChildSpec {
    program: Program,
    arguments: Vec<Argument>,
    environment: FixedEnv,
}

impl ContainedChildSpec {
    /// Build a fully validated child. `allowlist` must come from the tool
    /// owner and contain only absolute, tool-controlled programs.
    pub fn tool_owned(
        program_path: &str,
        allowlist: &[PathBuf],
        arguments: &[String],
        environment: BTreeMap<String, String>,
    ) -> Result<Self, ParityError> {
        reject_repository_controlled(program_path)?;
        let program =
            Program::new(program_path, allowlist).map_err(|_| ParityError::Containment {
                reason: "program".to_owned(),
            })?;
        let mut checked = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let value = Argument::new(argument.clone(), &PERMITTED_FLAGS).map_err(|_| {
                ParityError::Containment {
                    reason: "argument".to_owned(),
                }
            })?;
            checked.push(value);
        }
        let fixed = FixedEnv::new(environment).map_err(|_| ParityError::Containment {
            reason: "environment".to_owned(),
        })?;
        Ok(Self {
            program,
            arguments: checked,
            environment: fixed,
        })
    }

    pub fn program_path(&self) -> &Path {
        self.program.path()
    }

    pub fn argument_count(&self) -> usize {
        self.arguments.len()
    }

    pub fn environment(&self) -> &FixedEnv {
        &self.environment
    }

    /// Execute the manifested shim in a disposable contained child.
    pub fn execute(&self, budget: &mut SpawnBudget) -> Result<ReplayTrace, ParityError> {
        let output =
            run(&self.program, &self.arguments, &self.environment, budget).map_err(|_| {
                ParityError::Containment {
                    reason: "spawn".to_owned(),
                }
            })?;
        if output.timed_out {
            return Err(ParityError::Containment {
                reason: "timeout".to_owned(),
            });
        }
        let stdout = redact(&String::from_utf8_lossy(&output.stdout));
        let stderr = redact(&String::from_utf8_lossy(&output.stderr));
        Ok(ReplayTrace {
            stdout_content_id: content_id_for(stdout.text.as_bytes()),
            stderr_content_id: content_id_for(stderr.text.as_bytes()),
            exit_code: output.exit_code,
            redacted: stdout.redacted || stderr.redacted,
            truncated: output.truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment() -> BTreeMap<String, String> {
        let mut values = BTreeMap::new();
        values.insert("PATH".to_owned(), "C:/tools".to_owned());
        values
    }

    #[test]
    fn spec_construction_is_closed() {
        let allowed = vec![PathBuf::from("C:/tools/shim.exe")];
        let args = vec!["--case".to_owned(), "01".to_owned()];
        let spec =
            ContainedChildSpec::tool_owned("C:/tools/shim.exe", &allowed, &args, environment())
                .expect("spec");
        assert_eq!(spec.program_path(), Path::new("C:/tools/shim.exe"));
        assert_eq!(spec.argument_count(), 2);
        assert_eq!(spec.environment().values().len(), 1);
    }

    #[test]
    fn spec_refuses_repository_and_unvalidated_inputs() {
        let allowed = vec![PathBuf::from("C:/tools/shim.exe")];
        assert!(
            ContainedChildSpec::tool_owned(
                "contracts/holdouts/01/run.js",
                &allowed,
                &[],
                environment(),
            )
            .is_err()
        );
        assert!(
            ContainedChildSpec::tool_owned("C:/tools/other.exe", &allowed, &[], environment(),)
                .is_err()
        );
        assert!(
            ContainedChildSpec::tool_owned(
                "C:/tools/shim.exe",
                &allowed,
                &["--evil".to_owned()],
                environment(),
            )
            .is_err()
        );
        assert!(
            ContainedChildSpec::tool_owned("C:/tools/shim.exe", &allowed, &[], BTreeMap::new(),)
                .is_err()
        );
    }

    #[test]
    fn permitted_flags_are_closed() {
        assert_eq!(PERMITTED_FLAGS, ["--case", "--seed", "--replay", "--mask"]);
        assert!(!PERMITTED_FLAGS.contains(&"--allow-shell"));
        assert!(!PERMITTED_FLAGS.contains(&"--no-redact"));
    }
}

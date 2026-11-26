#![forbid(unsafe_code)]

//! Argv-only subprocess runner with a cleared environment and a watchdog.
//!
//! `Command::new` receives an absolute allowlisted program. There is no shell,
//! no `cmd`/`.bat`, no inherited environment, and the child is always reaped.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::security::error::SecurityError;
use crate::security::limits;

/// An absolute, statically allowlisted executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program(PathBuf);

impl Program {
    pub fn new(path: impl AsRef<Path>, allowlist: &[PathBuf]) -> Result<Self, SecurityError> {
        let candidate = path.as_ref();
        if !candidate.is_absolute() {
            return Err(SecurityError::Program {
                program: candidate.to_string_lossy().into_owned(),
            });
        }
        if !allowlist.iter().any(|allowed| allowed == candidate) {
            return Err(SecurityError::Program {
                program: candidate.to_string_lossy().into_owned(),
            });
        }
        Ok(Self(candidate.to_path_buf()))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

fn is_shell_metacharacter(character: char) -> bool {
    matches!(
        character,
        ';' | '|' | '&' | '$' | '`' | '>' | '<' | '(' | ')' | '\'' | '"' | '*' | '?' | '[' | ']'
    )
}

/// A single validated argv element. No shell parsing is ever performed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argument(String);

impl Argument {
    pub fn new(value: impl Into<String>, permitted_flags: &[&str]) -> Result<Self, SecurityError> {
        let value = value.into();
        if value.is_empty() {
            return Err(SecurityError::InvalidArgument {
                reason: "empty".to_owned(),
            });
        }
        if value.chars().any(|c| c.is_control()) {
            return Err(SecurityError::InvalidArgument {
                reason: "control-character".to_owned(),
            });
        }
        if value.chars().any(is_shell_metacharacter) {
            return Err(SecurityError::InvalidArgument {
                reason: "shell-metacharacter".to_owned(),
            });
        }
        if value.starts_with('-') && !permitted_flags.contains(&value.as_str()) {
            return Err(SecurityError::InvalidArgument {
                reason: "option-injection".to_owned(),
            });
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A fixed environment installed with `env_clear()` + `envs()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedEnv {
    values: BTreeMap<String, String>,
}

impl FixedEnv {
    const FORBIDDEN_KEY_FRAGMENTS: [&'static str; 5] =
        ["TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "APIKEY"];

    pub fn new(values: BTreeMap<String, String>) -> Result<Self, SecurityError> {
        for (key, value) in &values {
            if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
                return Err(SecurityError::Environment { name: key.clone() });
            }
            let upper = key.to_ascii_uppercase();
            if Self::FORBIDDEN_KEY_FRAGMENTS
                .iter()
                .any(|fragment| upper.contains(fragment))
            {
                return Err(SecurityError::Environment { name: key.clone() });
            }
        }
        if !values.contains_key("PATH") {
            return Err(SecurityError::Environment {
                name: "PATH".to_owned(),
            });
        }
        Ok(Self { values })
    }

    pub fn values(&self) -> &BTreeMap<String, String> {
        &self.values
    }
}

/// Bounded spawn count for one job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnBudget {
    used: u32,
}

impl SpawnBudget {
    pub fn new() -> Self {
        Self { used: 0 }
    }

    pub fn acquire(&mut self) -> Result<(), SecurityError> {
        limits::check_spawns(self.used.saturating_add(1))?;
        self.used = self.used.saturating_add(1);
        Ok(())
    }

    pub fn used(&self) -> u32 {
        self.used
    }
}

impl Default for SpawnBudget {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub truncated: bool,
    pub timed_out: bool,
}

fn drain_limited<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut remaining = cap.saturating_add(1);
    let mut clipped = false;
    while remaining > 0 {
        let want = buffer.len().min(remaining);
        match reader.read(&mut buffer[..want]) {
            Ok(0) => break,
            Ok(count) => {
                out.extend_from_slice(&buffer[..count]);
                remaining -= count;
            }
            Err(_) => break,
        }
    }
    if out.len() > cap {
        out.truncate(cap);
        clipped = true;
    }
    (out, clipped)
}

/// Run one child, poll it, kill it on timeout, and always reap it.
pub fn run(
    program: &Program,
    arguments: &[Argument],
    environment: &FixedEnv,
    budget: &mut SpawnBudget,
) -> Result<RunnerOutput, SecurityError> {
    budget.acquire()?;

    let mut command = Command::new(program.path());
    command.args(arguments.iter().map(Argument::as_str));
    command.env_clear();
    command.envs(
        environment
            .values()
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    );
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|error| SecurityError::Io {
        reason: error.to_string(),
    })?;
    let stdout_pipe = child.stdout.take().expect("stdout is piped");
    let stderr_pipe = child.stderr.take().expect("stderr is piped");
    let cap = limits::MAX_CAPTURED_BYTES as usize;
    let stdout_thread = thread::spawn(move || drain_limited(stdout_pipe, cap));
    let stderr_thread = thread::spawn(move || drain_limited(stderr_pipe, cap));

    let started = Instant::now();
    let mut killed = false;
    let mut timed_out = false;
    let exit_code: i32;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code().unwrap_or(130);
                break;
            }
            Ok(None) => {
                let elapsed = started.elapsed();
                if !killed && elapsed >= limits::runner_timeout() {
                    let _ = child.kill();
                    killed = true;
                    timed_out = true;
                }
                if killed && elapsed >= limits::hard_timeout() + Duration::from_secs(5) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SecurityError::Timeout {
                        seconds: limits::HARD_TIMEOUT_SECS,
                    });
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SecurityError::Io {
                    reason: error.to_string(),
                });
            }
        }
    }
    // Reap exactly once here; no Drop-based timeout or zombie remains.
    let _ = child.wait();

    let (stdout, stdout_clipped) = stdout_thread.join().unwrap_or_default();
    let (stderr, stderr_clipped) = stderr_thread.join().unwrap_or_default();
    Ok(RunnerOutput {
        stdout,
        stderr,
        exit_code,
        truncated: stdout_clipped || stderr_clipped || timed_out,
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_must_be_absolute_and_allowlisted() {
        let allowed = vec![PathBuf::from("C:/tools/runner.exe")];
        assert!(Program::new("runner.exe", &allowed).is_err());
        assert!(Program::new("C:/other/runner.exe", &allowed).is_err());
        assert_eq!(
            Program::new("C:/tools/runner.exe", &allowed)
                .unwrap()
                .path(),
            Path::new("C:/tools/runner.exe")
        );
    }

    #[test]
    fn argument_grammar_closes_shell_and_option_injection() {
        assert_eq!(
            Argument::new("--flag", &["--flag"]).unwrap().as_str(),
            "--flag"
        );
        assert!(Argument::new("--evil", &["--flag"]).is_err());
        assert!(Argument::new("a;b", &[]).is_err());
        assert!(Argument::new("a|b", &[]).is_err());
        assert!(Argument::new("a\n", &[]).is_err());
        assert!(Argument::new("", &[]).is_err());
    }

    #[test]
    fn environment_is_closed() {
        let mut values = BTreeMap::new();
        values.insert("PATH".to_owned(), "C:/bin".to_owned());
        assert!(FixedEnv::new(values.clone()).is_ok());
        values.insert("API_TOKEN".to_owned(), "x".to_owned());
        assert!(FixedEnv::new(values).is_err());
        assert!(FixedEnv::new(BTreeMap::new()).is_err());
    }

    #[test]
    fn spawn_budget_enforces_twenty() {
        let mut budget = SpawnBudget::new();
        for _ in 0..limits::MAX_SPAWNS {
            assert!(budget.acquire().is_ok());
        }
        assert!(budget.acquire().is_err());
        assert_eq!(budget.used(), limits::MAX_SPAWNS);
    }

    #[test]
    fn drain_is_capped_and_marks_truncation() {
        let data = [b'x'; 100];
        let (bytes, clipped) = drain_limited(&data[..], 8);
        assert_eq!(bytes.len(), 8);
        assert!(clipped);
        let (bytes, clipped) = drain_limited(&data[..8], 8);
        assert_eq!(bytes.len(), 8);
        assert!(!clipped);
    }
}

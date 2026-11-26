#![forbid(unsafe_code)]

//! Closed, non-relaxable security error vocabulary.
//!
//! No variant carries an executable, a shell, a URL, an authentication value,
//! an approval token, or a path outside the startup capability directory.

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecurityError {
    #[error("security limit exceeded: {limit}")]
    LimitExceeded { limit: &'static str },
    #[error("relative path rejected: {reason}")]
    InvalidPath { reason: String },
    #[error("case-insensitive path collision: {path}")]
    Collision { path: String },
    #[error("symbolic link rejected: {path}")]
    Symlink { path: String },
    #[error("filesystem operation failed: {reason}")]
    Io { reason: String },
    #[error("program is not an absolute allowlisted path: {program}")]
    Program { program: String },
    #[error("argument rejected: {reason}")]
    InvalidArgument { reason: String },
    #[error("environment variable rejected: {name}")]
    Environment { name: String },
    #[error("runner timeout after {seconds} seconds")]
    Timeout { seconds: u64 },
    #[error("spawn budget exhausted: {used}/{max}")]
    SpawnBudget { used: u32, max: u32 },
    #[error("global promotion lock is held")]
    LockContention,
    #[error("undo verification failed: {reason}")]
    Undo { reason: String },
    #[error("tool definition hash mismatch")]
    ToolHashMismatch,
    #[error("tool definition digest is malformed")]
    MalformedDigest,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_stable_and_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SecurityError>();
        assert_eq!(
            SecurityError::LimitExceeded { limit: "artifact" }.to_string(),
            "security limit exceeded: artifact"
        );
    }
}

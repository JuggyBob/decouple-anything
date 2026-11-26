#![forbid(unsafe_code)]

//! Typed, non-relaxable errors shared by configuration, utilities and loaders.
//!
//! Every error variant is closed: none of them carries an executable, a shell,
//! a URL, an authentication value or a path that escapes the capability root.

use thiserror::Error;

/// Errors produced while parsing or resolving the frozen configuration.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("configuration contract version must be v1.0.0; found {found}")]
    ContractVersion { found: String },
    #[error("configuration TOML is invalid: {message}")]
    Parse { message: String },
    #[error("configuration contains forbidden key '{key}'")]
    ForbiddenKey { key: String },
    #[error("configuration field '{field}' has an invalid value: {reason}")]
    InvalidValue { field: String, reason: String },
    #[error("configuration is missing required field '{field}'")]
    MissingField { field: String },
    #[error("environment variable '{name}' is not an allowed DECOUPLE_* key")]
    UnknownEnvironment { name: String },
    #[error("environment variable '{name}' has an invalid value: {reason}")]
    InvalidEnvironment { name: String, reason: String },
    #[error("configuration flag '{name}' has an invalid value: {reason}")]
    InvalidFlag { name: String, reason: String },
    #[error("configuration file '{path}' could not be read: {reason}")]
    Io { path: String, reason: String },
    #[error("configuration file '{path}' is a symbolic link")]
    Symlink { path: String },
    #[error("configuration file '{path}' exceeds the {limit}-byte limit")]
    TooLarge { path: String, limit: u64 },
    #[error("user configuration directory is unavailable")]
    NoUserConfigDir,
}

/// Errors from the containment-first relative-path guard.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathGuardError {
    #[error("relative path is empty")]
    Empty,
    #[error("relative path exceeds 4096 bytes")]
    TooLong,
    #[error("relative path must not be absolute")]
    Absolute,
    #[error("relative path must not contain a backslash or colon")]
    ForbiddenSeparator,
    #[error("relative path contains a parent-directory segment")]
    Traversal,
    #[error("relative path contains a reserved device name")]
    ReservedDevice,
    #[error("relative path has a trailing space or period")]
    TrailingSpaceOrPeriod,
    #[error("relative path contains a control character")]
    ControlCharacter,
    #[error("relative path has a non-normalized component")]
    NonNormalized,
}

/// Errors from program and argv validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArgumentError {
    #[error("argument is empty")]
    Empty,
    #[error("argument contains a control character")]
    ControlCharacter,
    #[error("argument contains shell metacharacter '{ch}'")]
    ShellMetacharacter { ch: char },
    #[error("argument '{value}' looks like an injected option")]
    OptionInjection { value: String },
    #[error("program '{value}' must be an absolute path")]
    RelativeProgram { value: String },
    #[error("program '{value}' is not in the static allowlist")]
    ProgramNotAllowlisted { value: String },
    #[error("flag '{name}' is forbidden by the frozen contract")]
    ForbiddenFlag { name: String },
    #[error("argument '{value}' contains a path escape sequence")]
    PathEscape { value: String },
}

/// Errors from RFC 8785 canonicalization and hashing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JcsError {
    #[error("number '{value}' is not a finite RFC 8785 number")]
    NonFiniteNumber { value: String },
    #[error("value cannot be canonicalized: {reason}")]
    Unsupported { reason: String },
}

/// Convenience result alias for configuration resolution.
pub type ConfigResult<T> = Result<T, ConfigError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_error_message_is_stable() {
        let error = ConfigError::ContractVersion {
            found: "v0.9.0".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "configuration contract version must be v1.0.0; found v0.9.0"
        );
    }

    #[test]
    fn errors_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ConfigError>();
        assert_send_sync::<PathGuardError>();
        assert_send_sync::<ArgumentError>();
        assert_send_sync::<JcsError>();
    }
}

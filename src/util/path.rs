#![forbid(unsafe_code)]

//! Containment-first validation for the relative paths allowed by config.
//!
//! The accepted grammar is the frozen `relativePath` pattern from
//! `contracts/config.schema.json`, tightened with the trailing space/period
//! and control-character rules from the frozen security policy.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::error::PathGuardError;

/// Maximum accepted length of a relative path, matching the frozen schema.
pub const MAX_RELATIVE_PATH_BYTES: usize = 4096;

/// A validated relative path. Construction is the only way to obtain one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RelativePath(String);

impl RelativePath {
    pub fn new(value: impl Into<String>) -> Result<Self, PathGuardError> {
        let value = value.into();
        validate_relative_path(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl FromStr for RelativePath {
    type Err = PathGuardError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl AsRef<str> for RelativePath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validate a path against the frozen relative-path grammar.
pub fn validate_relative_path(value: &str) -> Result<(), PathGuardError> {
    if value.is_empty() {
        return Err(PathGuardError::Empty);
    }
    if value.len() > MAX_RELATIVE_PATH_BYTES {
        return Err(PathGuardError::TooLong);
    }
    if value.starts_with('/') {
        return Err(PathGuardError::Absolute);
    }
    if value
        .chars()
        .any(|character| (character as u32) < 0x20 || character == '\u{007f}')
    {
        return Err(PathGuardError::ControlCharacter);
    }
    if value.contains('\\') || value.contains(':') {
        return Err(PathGuardError::ForbiddenSeparator);
    }
    if value.starts_with("//") {
        return Err(PathGuardError::Absolute);
    }
    for segment in value.split('/') {
        if segment.is_empty() {
            return Err(PathGuardError::NonNormalized);
        }
        if segment == ".." {
            return Err(PathGuardError::Traversal);
        }
        if segment == "." {
            return Err(PathGuardError::NonNormalized);
        }
        if segment.ends_with(' ') || segment.ends_with('.') {
            return Err(PathGuardError::TrailingSpaceOrPeriod);
        }
        if is_reserved_device_name(segment) {
            return Err(PathGuardError::ReservedDevice);
        }
    }
    Ok(())
}

/// Case-insensitive Windows device-name check, including an optional extension.
pub fn is_reserved_device_name(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    if let Some(number) = base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
    {
        return matches!(number, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_relative_paths() {
        assert!(validate_relative_path(".decouple/worktree").is_ok());
        assert!(validate_relative_path("src/core/o200k_base.tiktoken").is_ok());
    }

    #[test]
    fn rejects_absolute_and_traversal() {
        assert_eq!(
            validate_relative_path("/etc/passwd"),
            Err(PathGuardError::Absolute)
        );
        assert_eq!(
            validate_relative_path("a/../b"),
            Err(PathGuardError::Traversal)
        );
        assert_eq!(validate_relative_path(".."), Err(PathGuardError::Traversal));
    }

    #[test]
    fn rejects_windows_escapes_and_devices() {
        assert_eq!(
            validate_relative_path(r"C:\secret"),
            Err(PathGuardError::ForbiddenSeparator)
        );
        assert_eq!(
            validate_relative_path("\\\\?\\C:\\secret"),
            Err(PathGuardError::ForbiddenSeparator)
        );
        assert_eq!(
            validate_relative_path("CON.txt"),
            Err(PathGuardError::ReservedDevice)
        );
        assert_eq!(
            validate_relative_path("src/lpt9"),
            Err(PathGuardError::ReservedDevice)
        );
    }

    #[test]
    fn rejects_trailing_space_or_period() {
        assert_eq!(
            validate_relative_path("a."),
            Err(PathGuardError::TrailingSpaceOrPeriod)
        );
        assert_eq!(
            validate_relative_path("a/b "),
            Err(PathGuardError::TrailingSpaceOrPeriod)
        );
    }

    #[test]
    fn empty_and_too_long_are_rejected() {
        assert_eq!(validate_relative_path(""), Err(PathGuardError::Empty));
        let long = "a".repeat(MAX_RELATIVE_PATH_BYTES + 1);
        assert_eq!(validate_relative_path(&long), Err(PathGuardError::TooLong));
    }

    #[test]
    fn newtype_roundtrip() {
        let path = RelativePath::new("state/data.json").expect("valid path");
        assert_eq!(path.as_str(), "state/data.json");
        assert_eq!(RelativePath::from_str("state/data.json"), Ok(path));
    }

    #[test]
    fn device_name_helper() {
        assert!(is_reserved_device_name("con"));
        assert!(is_reserved_device_name("COM1.log"));
        assert!(is_reserved_device_name("LPT9"));
        assert!(!is_reserved_device_name("COM0"));
        assert!(!is_reserved_device_name("console"));
    }
}

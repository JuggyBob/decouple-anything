#![forbid(unsafe_code)]

//! Program and argv grammar guards.
//!
//! These helpers make it impossible for a configuration value, environment
//! value or tool argument to turn into a shell command, an option injection, a
//! relative program or an escaping path. They are pure string checks.

use crate::error::ArgumentError;

/// Flags that the frozen contract explicitly forbids. They never exist.
pub const FORBIDDEN_FLAGS: &[&str] = &[
    "--allow-shell",
    "--no-redact",
    "--include-pii",
    "--allow-local-db",
    "allow-shell",
    "no-redact",
    "include-pii",
    "allow-local-db",
];

const SHELL_METACHARACTERS: &[char] = &[';', '|', '&', '$', '`', '(', ')', '<', '>'];

/// How a value is interpreted during argument validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    /// A positional or option value: a leading `-` is an injection attempt.
    Value,
    /// An option name: a leading `-` is expected.
    OptionName,
}

/// Validate a single argv token without executing or expanding it.
pub fn validate_argument(value: &str, mode: ValidationMode) -> Result<(), ArgumentError> {
    if value.is_empty() {
        return Err(ArgumentError::Empty);
    }
    if value
        .chars()
        .any(|character| (character as u32) < 0x20 || character == '\u{007f}')
    {
        return Err(ArgumentError::ControlCharacter);
    }
    if let Some(character) = value
        .chars()
        .find(|character| SHELL_METACHARACTERS.contains(character))
    {
        return Err(ArgumentError::ShellMetacharacter { ch: character });
    }
    if value.contains("\\\\?\\") || value.contains("\\\\.\\") || has_parent_segment(value) {
        return Err(ArgumentError::PathEscape {
            value: value.to_owned(),
        });
    }
    if mode == ValidationMode::Value && value.starts_with('-') {
        return Err(ArgumentError::OptionInjection {
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn has_parent_segment(value: &str) -> bool {
    value.split(['/', '\\']).any(|segment| segment == "..")
}

/// Validate that a program token is an absolute, shell-free path.
pub fn validate_program(program: &str) -> Result<(), ArgumentError> {
    validate_argument(program, ValidationMode::Value)?;
    let windows_absolute = program.len() >= 3
        && program.as_bytes()[0].is_ascii_alphabetic()
        && program.as_bytes()[1] == b':'
        && (program.as_bytes()[2] == b'\\' || program.as_bytes()[2] == b'/');
    if !(program.starts_with('/') || windows_absolute) {
        return Err(ArgumentError::RelativeProgram {
            value: program.to_owned(),
        });
    }
    if program.ends_with(' ') || program.ends_with('.') {
        return Err(ArgumentError::PathEscape {
            value: program.to_owned(),
        });
    }
    Ok(())
}

/// Validate a program against a caller-owned static allowlist of absolute paths.
pub fn validate_program_allowlisted(
    program: &str,
    allowlist: &[&str],
) -> Result<(), ArgumentError> {
    validate_program(program)?;
    if !allowlist.contains(&program) {
        return Err(ArgumentError::ProgramNotAllowlisted {
            value: program.to_owned(),
        });
    }
    Ok(())
}

/// True when a flag name is one of the four forbidden contract flags.
pub fn is_forbidden_flag(name: &str) -> bool {
    let normalized = name.trim_start_matches('-');
    FORBIDDEN_FLAGS
        .iter()
        .any(|flag| flag.trim_start_matches('-') == normalized)
}

/// Reject a forbidden flag before it can reach any option parser.
pub fn reject_forbidden_flag(name: &str) -> Result<(), ArgumentError> {
    if is_forbidden_flag(name) {
        Err(ArgumentError::ForbiddenFlag {
            name: name.to_owned(),
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_values() {
        assert!(validate_argument("typescript", ValidationMode::Value).is_ok());
        assert!(validate_argument("--format", ValidationMode::OptionName).is_ok());
    }

    #[test]
    fn rejects_shell_metacharacters() {
        assert_eq!(
            validate_argument("a;rm -rf", ValidationMode::Value),
            Err(ArgumentError::ShellMetacharacter { ch: ';' })
        );
        assert!(validate_argument("a && b", ValidationMode::Value).is_err());
        assert!(validate_argument("$(id)", ValidationMode::Value).is_err());
    }

    #[test]
    fn rejects_option_injection() {
        assert_eq!(
            validate_argument("--no-redact", ValidationMode::Value),
            Err(ArgumentError::OptionInjection {
                value: "--no-redact".to_owned()
            })
        );
    }

    #[test]
    fn rejects_path_escape() {
        assert!(validate_argument(r"..\secret", ValidationMode::Value).is_err());
        assert!(validate_argument(r"\\?\C:\secret", ValidationMode::Value).is_err());
    }

    #[test]
    fn program_must_be_absolute_and_allowlisted() {
        let allowed = [r"C:\Program Files\Git\bin\bash.exe"];
        assert!(validate_program_allowlisted(allowed[0], &allowed).is_ok());
        assert_eq!(
            validate_program_allowlisted("bash", &allowed),
            Err(ArgumentError::RelativeProgram {
                value: "bash".to_owned()
            })
        );
        assert_eq!(
            validate_program_allowlisted(r"C:\Windows\System32\cmd.exe", &allowed),
            Err(ArgumentError::ProgramNotAllowlisted {
                value: r"C:\Windows\System32\cmd.exe".to_owned()
            })
        );
    }

    #[test]
    fn forbidden_flags_are_closed() {
        for flag in [
            "--allow-shell",
            "--no-redact",
            "--include-pii",
            "--allow-local-db",
        ] {
            assert!(is_forbidden_flag(flag));
            assert!(reject_forbidden_flag(flag).is_err());
        }
        assert!(reject_forbidden_flag("--format").is_ok());
    }
}

#![forbid(unsafe_code)]

//! Program/argv/path guards and typed, non-relaxable error vocabularies.

use crate::error::{ArgumentError, ConfigError, JcsError, PathGuardError};
use crate::util::args::{
    FORBIDDEN_FLAGS, ValidationMode, is_forbidden_flag, reject_forbidden_flag, validate_argument,
    validate_program, validate_program_allowlisted,
};
use crate::util::path::{
    MAX_RELATIVE_PATH_BYTES, RelativePath, is_reserved_device_name, validate_relative_path,
};

#[test]
fn relative_path_newtype_maps_each_rejection_to_its_closed_error() {
    let path = RelativePath::new("state/data.json").expect("valid relative path");
    assert_eq!(path.as_str(), "state/data.json");
    assert_eq!(path.into_string(), "state/data.json");
    assert_eq!(
        "state/data.json".parse::<RelativePath>().unwrap(),
        RelativePath::new("state/data.json").unwrap()
    );

    let cases: Vec<(&str, PathGuardError)> = vec![
        ("", PathGuardError::Empty),
        ("/etc/passwd", PathGuardError::Absolute),
        ("//server/share", PathGuardError::Absolute),
        (r"C:\secret", PathGuardError::ForbiddenSeparator),
        (r"\\?\C:\secret", PathGuardError::ForbiddenSeparator),
        ("a:b", PathGuardError::ForbiddenSeparator),
        ("a/../b", PathGuardError::Traversal),
        ("..", PathGuardError::Traversal),
        ("./a", PathGuardError::NonNormalized),
        ("a//b", PathGuardError::NonNormalized),
        ("CON.txt", PathGuardError::ReservedDevice),
        ("src/lpt9", PathGuardError::ReservedDevice),
        ("a.", PathGuardError::TrailingSpaceOrPeriod),
        ("a/b ", PathGuardError::TrailingSpaceOrPeriod),
        ("tab\there", PathGuardError::ControlCharacter),
    ];
    for (input, expected) in cases {
        assert_eq!(validate_relative_path(input), Err(expected.clone()), "input {input:?}");
        assert!(RelativePath::new(input).is_err(), "input {input:?}");
    }
    let too_long = "a".repeat(MAX_RELATIVE_PATH_BYTES + 1);
    assert_eq!(
        validate_relative_path(&too_long),
        Err(PathGuardError::TooLong)
    );

    assert!(is_reserved_device_name("con"));
    assert!(is_reserved_device_name("COM1.log"));
    assert!(is_reserved_device_name("LPT9"));
    assert!(!is_reserved_device_name("COM0"));
    assert!(!is_reserved_device_name("console"));
}

#[test]
fn argv_validation_rejects_shell_option_and_path_injection() {
    assert!(validate_argument("typescript", ValidationMode::Value).is_ok());
    assert!(validate_argument("--format", ValidationMode::OptionName).is_ok());
    for value in [
        "a;rm -rf",
        "a && b",
        "$(id)",
        "`whoami`",
        "a|b",
        "a>b",
        "a<b",
        "a(b)",
        "$HOME",
    ] {
        assert!(validate_argument(value, ValidationMode::Value).is_err(), "accepted {value:?}");
    }
    assert_eq!(
        validate_argument("", ValidationMode::Value),
        Err(ArgumentError::Empty)
    );
    assert!(matches!(
        validate_argument("a\u{0001}b", ValidationMode::Value),
        Err(ArgumentError::ControlCharacter)
    ));
    assert!(matches!(
        validate_argument("--no-redact", ValidationMode::Value),
        Err(ArgumentError::OptionInjection { .. })
    ));
    assert!(matches!(
        validate_argument(r"..\secret", ValidationMode::Value),
        Err(ArgumentError::PathEscape { .. })
    ));
    assert!(matches!(
        validate_argument(r"\\?\C:\secret", ValidationMode::Value),
        Err(ArgumentError::PathEscape { .. })
    ));
}

#[test]
fn program_must_be_absolute_and_on_a_static_allowlist() {
    let allowed = ["C:/ToolCache/target/decouple-anything/debug/decouple-anything.exe"];
    assert!(validate_program("/usr/bin/true").is_ok());
    assert!(validate_program(allowed[0]).is_ok());
    assert_eq!(
        validate_program_allowlisted("bash", &allowed),
        Err(ArgumentError::RelativeProgram { value: "bash".into() })
    );
    assert_eq!(
        validate_program_allowlisted("C:/Windows/System32/cmd.exe", &allowed),
        Err(ArgumentError::ProgramNotAllowlisted {
            value: "C:/Windows/System32/cmd.exe".into()
        })
    );
    assert!(validate_program_allowlisted(allowed[0], &allowed).is_ok());
    assert!(validate_program("C:/tool.exe ").is_err());
}

#[test]
fn the_four_forbidden_flags_do_not_exist_in_any_spelling() {
    assert_eq!(FORBIDDEN_FLAGS.len(), 8);
    for flag in [
        "--allow-shell",
        "--no-redact",
        "--include-pii",
        "--allow-local-db",
        "allow-shell",
        "no-redact",
        "include-pii",
        "allow-local-db",
    ] {
        assert!(is_forbidden_flag(flag), "flag not closed: {flag}");
        assert_eq!(
            reject_forbidden_flag(flag),
            Err(ArgumentError::ForbiddenFlag { name: flag.into() })
        );
    }
    assert!(reject_forbidden_flag("--format").is_ok());
    assert!(reject_forbidden_flag("--project").is_ok());
}

#[test]
fn typed_error_messages_are_stable_and_never_leak_a_relaxation() {
    assert_eq!(
        ConfigError::ContractVersion { found: "v0.9.0".into() }.to_string(),
        "configuration contract version must be v1.0.0; found v0.9.0"
    );
    assert_eq!(
        ConfigError::ForbiddenKey { key: "shell".into() }.to_string(),
        "configuration contains forbidden key 'shell'"
    );
    assert_eq!(
        PathGuardError::Traversal.to_string(),
        "relative path contains a parent-directory segment"
    );
    assert_eq!(
        ArgumentError::ForbiddenFlag { name: "--allow-shell".into() }.to_string(),
        "flag '--allow-shell' is forbidden by the frozen contract"
    );
    assert_eq!(
        JcsError::NonFiniteNumber { value: "NaN".into() }.to_string(),
        "number 'NaN' is not a finite RFC 8785 number"
    );
    assert_eq!(
        JcsError::Unsupported { reason: "x".into() }.to_string(),
        "value cannot be canonicalized: x"
    );
}

#[test]
fn every_error_type_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ConfigError>();
    assert_send_sync::<PathGuardError>();
    assert_send_sync::<ArgumentError>();
    assert_send_sync::<JcsError>();
}

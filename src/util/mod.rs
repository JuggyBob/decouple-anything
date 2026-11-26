#![forbid(unsafe_code)]

//! Pure, dependency-light safety utilities.
//!
//! Nothing in this module opens a socket, starts a process, uses `unsafe`, or
//! reads a secret. All helpers are deterministic and total over their inputs.

pub mod args;
pub mod jcs;
pub mod path;

pub use args::{
    FORBIDDEN_FLAGS, ValidationMode, is_forbidden_flag, reject_forbidden_flag, validate_argument,
    validate_program, validate_program_allowlisted,
};
pub use jcs::{
    EvidenceCommand, canonical_json, canonical_json_value, canonical_sha256_hex, escape_jcs_string,
    evidence_fingerprint, sha256_hex,
};
pub use path::{RelativePath, is_reserved_device_name, validate_relative_path};

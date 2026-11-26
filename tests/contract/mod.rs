#![forbid(unsafe_code)]

//! Independent, fail-closed v1.0.0 contract tests.
//!
//! Every assertion in this suite is derived from frozen, architect-owned bytes:
//! `contracts/*.json`, `contracts/result-envelope.schema.json`,
//! `docs/contracts/*.json` and `security/tool-manifest.sha256`. No holdout byte
//! is read, no snapshot is written, and no implementation module other than
//! the frozen `src/contracts/**` constants is attached.

pub mod cli_contract;
pub mod config_precedence;
pub mod envelope;
pub mod exit_codes;
pub mod honesty;
pub mod jcs_digest;
pub mod status_vocabulary;

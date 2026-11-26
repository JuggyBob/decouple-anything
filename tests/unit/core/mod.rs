#![forbid(unsafe_code)]

//! Independent, fail-closed unit tests for the core layer (W1b unit-tests-core).
//!
//! This module is included by the role-scoped harness as
//! `crate::tests::unit::core`. Every assertion is derived from the frozen
//! v1.0.0 contracts (`CONTRACTS.md`, `contracts/*.json`,
//! `docs/contracts/*.json`) and never from an implementer self-report.
//! No `#[ignore]`, `todo!`, snapshot write or implementation repair is used.

pub mod config;
pub mod coupling;
pub mod frozen;
pub mod gaps;
pub mod gaps2;
pub mod gaps3;
pub mod gate;
pub mod guards;
pub mod jcs;
pub mod round2;
pub mod round4;
pub mod round3;
pub mod seams;
pub mod validation;

/// A syntactically valid content id whose 64 hex digits are `n` repeated.
pub(crate) fn cid(n: u8) -> String {
    format!("sha256:{}", format!("{n:02x}").repeat(32))
}

pub(crate) fn cid_a() -> String {
    cid(0x11)
}

pub(crate) fn cid_b() -> String {
    cid(0x22)
}

pub(crate) fn cid_c() -> String {
    cid(0x33)
}

pub(crate) fn cid_d() -> String {
    cid(0x44)
}

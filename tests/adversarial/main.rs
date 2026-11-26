#![forbid(unsafe_code)]

//! W3 independent adversarial suite.
//!
//! This file is the auto-discovered Cargo integration-test target
//! `adversarial`. The `#[path]` spine below yields canonical test names
//! `tests::adversarial::caseNN_*`, which the exact nextest filter
//! `test(/^tests::adversarial::/)` selects. No repository byte is executed as
//! an instruction and no product state is mutated.

#[cfg(test)]
#[path = "suite.rs"]
mod tests;

#![forbid(unsafe_code)]

//! Cargo integration-test root for the independent W3 parity/gate suite.
//!
//! Cargo auto-discovers `tests/*/main.rs` targets. This file lives inside the
//! role-owned `tests/unit/parity/**` tree and attaches the engine tests to the
//! product crate's own test target so `cargo llvm-cov` instruments
//! `src/parity/**` and `src/gate/**` while they execute.

#[cfg(test)]
#[path = "engine.rs"]
mod engine;

#[cfg(test)]
#[path = "coverage.rs"]
mod coverage;

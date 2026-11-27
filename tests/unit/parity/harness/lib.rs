#![forbid(unsafe_code)]

//! Workspace harness that attaches the role-owned parity/gate tests to a
//! workspace containing the product crate, so llvm-cov instruments the engine
//! sources while these independent assertions execute.

#[cfg(test)]
#[path = "../engine.rs"]
mod engine;

#[cfg(test)]
#[path = "../coverage.rs"]
mod coverage;

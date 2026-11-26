#![forbid(unsafe_code)]

//! Independent W2a parity unit suite.
//!
//! Every assertion is derived from the frozen v1.0.0 contract vocabulary and
//! the canonical `src/contracts` / `src/model` types. No holdout byte is read,
//! no fixture source is executed, and no snapshot is written. The suite is
//! compiled through the role-scoped harness at
//! `reports/unit-tests-parity/w2a/typecheck-crate`, which attaches it as
//! `tests::unit::parity::*`.

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod gate_mapping;
#[cfg(test)]
mod honesty;
#[cfg(test)]
mod holdout_isolation;
#[cfg(test)]
mod mutation;
#[cfg(test)]
mod perf_precedence;
#[cfg(test)]
mod stabilization;
#[cfg(test)]
mod vocabulary;

#![forbid(unsafe_code)]

//! Independent W2b performance unit suite.
//!
//! Every assertion is derived from the frozen v1.0.0 perf schemas, ADR-0005,
//! `contracts/status-vocabulary.json` and first-principles statistics. No
//! implementation source is edited, no holdout byte is read, no snapshot is
//! written and nothing is retried. The suite is compiled through the
//! role-scoped harness at `reports/unit-tests-perf/w2b/typecheck-crate`, which
//! attaches it as `tests::unit::perf::*`.

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod percentile;
#[cfg(test)]
mod abba;
#[cfg(test)]
mod stats_tost;
#[cfg(test)]
mod bootstrap;
#[cfg(test)]
mod holm;
#[cfg(test)]
mod verdict;
#[cfg(test)]
mod honesty;
#[cfg(test)]
mod coverage;
// Round 2: the implementation's own test module is attached under this
// role's filter so its test-only lines are measured instead of reported as an
// artificial gap. This is a test-only #[path] include; no source is edited.
#[cfg(test)]
#[path = "../../../src/perf/tests.rs"]
mod implementation_tests;

#![forbid(unsafe_code)]

//! Independent, fail-closed surface invariants shared by the CLI and MCP.
//!
//! These tests read only frozen contract bytes and the architect-owned
//! `src/contracts/**` constants. No implementation module from `src/cli/**`
//! or `src/mcp/**` is attached: those are owned by other W2b roles. No
//! holdout byte is read and no snapshot is written.

pub mod dual_era;
pub mod envelopes;
pub mod honesty_scope;
pub mod ndjson;
pub mod progress_cancel;
pub mod toolhash;

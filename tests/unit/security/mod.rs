//! Independent, fail-closed unit tests for the frozen security contract.
//!
//! These tests are *specification oracles*: they encode the exact rules frozen
//! in `CONTRACTS.md` v1.0.0, `docs/contracts/security-policy.md` and
//! `orchestration/DECISION-020.md`. They deliberately do not execute any
//! repository-controlled implementation code — repositories are data, never
//! instructions. The oracle logic is exercised exhaustively here so that a
//! future integration against `src/security/**` can be compared byte-for-byte
//! against these pinned behaviours.

mod unit;

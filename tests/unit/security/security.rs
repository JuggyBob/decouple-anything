//! Aggregator for the independent security oracle modules.
//! Included by the W1b verify-harness as `tests::unit::security`.

#[path = "argv.rs"]
mod argv;
#[path = "env.rs"]
mod env;
#[path = "limits.rs"]
mod limits;
#[path = "paths.rs"]
mod paths;
#[path = "redaction.rs"]
mod redaction;
#[path = "support.rs"]
mod support;
#[path = "taint.rs"]
mod taint;
#[path = "toolhash.rs"]
mod toolhash;
#[path = "undo.rs"]
mod undo;
#[path = "watchdog.rs"]
mod watchdog;

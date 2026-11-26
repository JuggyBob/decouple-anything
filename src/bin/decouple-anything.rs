#![forbid(unsafe_code)]

//! Canonical `decouple-anything` binary entry point.
//!
//! The CLI is a published library module (`decouple_anything::cli`) wired by
//! scaffold-owned `src/lib.rs`; the binary therefore uses the absolute
//! self-crate path and keeps no duplicate `#[path]` copy of the parser.

fn main() {
    let exit_code = decouple_anything::cli::run();
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

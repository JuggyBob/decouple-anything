#![forbid(unsafe_code)]

//! Tool-owned, hash-manifested replay shim used only by independent tests.
//! It emits deterministic bytes for an argv-only invocation and reads no
//! repository file, holdout byte or environment token.

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    println!("replay:{}", arguments.join(","));
    eprintln!("replay-stderr");
}

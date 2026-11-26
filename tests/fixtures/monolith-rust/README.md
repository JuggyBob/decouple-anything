# monolith-rust (v2-only)

STATUS: **v2-only — EXCLUDED from G1–G4.**

The MVP (G1–G4) parses and analyzes TypeScript/JavaScript and Python only. This
Rust fixture is retained as a v2 demonstration target; no gate in G1–G4 parses,
builds, executes, or scores it. It contains no dependencies, no network access,
no process spawning, and no secrets. The verification runner records its
SHA-256 only; it never invokes `cargo` on this directory.

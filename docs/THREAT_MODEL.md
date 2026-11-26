# Threat model — `decouple-anything`

This document is derived from the frozen authority `docs/contracts/security-policy.md`. It does not modify that policy or the byte-identical published copy `SECURITY.md`.

## Assets and trust boundaries

| Boundary | Input | Control |
|---|---|---|
| Repo/worktree → tool | Untrusted source bytes, config, git metadata | Parsed under frozen size/depth limits; never executed as instructions |
| Tool → subprocess | Caller-supplied test/bench commands | `std::process::Command` with an absolute allowlisted program, argv only, `env_clear()` + fixed `envs()`, capped output, watchdog, mandatory reap |
| Tool → filesystem | Relative paths from untrusted input | One `cap_std::fs::Dir` opened at startup; all I/O relative; traversal, absolute, UNC, ADS, device, trailing-space/period, control and symlink forms rejected |
| Tool → MCP/LLM | Tool definitions and resources | Full definition JCS/SHA-256 verified at startup and before each call; strict `deny_unknown_fields`/schemars; authorization in trusted Rust |
| Tool → reports | Raw tool/model output | 14 secret classes redacted before hashing, fingerprinting, logs or snapshots; rollback hash-verified |

`decouple-anything` is not a process sandbox. OS isolation and least privilege are operator responsibilities. There is no human confirmation gate and no approval token.

## Enforced controls

- Rust 2024, MSRV 1.88, `#![forbid(unsafe_code)]`; exact pins; committed lockfile.
- Budgets in `src/security/limits.rs`: 25 MiB artifact, 100 MiB decompressed, 8 MiB/entry, 500 entries, 16 KiB line, 1 MiB captured / 8 KiB emitted tail, 120 s runner, 600 s hard, ≤20 spawns, mode 0700; every clip sets `truncated:true`.
- `src/security/process.rs`: no shell/cmd/bat; `try_wait → kill → wait`; a reader thread caps stdout and stderr; the child is reaped exactly once.
- `src/security/capability.rs`: startup-only ambient authority; case-insensitive collision register; `DirExt::open_dir_nofollow` and `symlink_metadata` for link refusal.
- `src/security/redaction.rs`: 14 classes, stable `[REDACTED:Class]` placeholders, no raw secret in artifacts.
- `src/security/taint.rs`: instruction-like text produces `BLOCKED` with `taintBlocked:true`, `requiresFreshSession:true` and `approvalToken:null`.
- `src/security/promotion.rs`: byte-exact undo under a non-blocking global promotion lock; mismatch or contention blocks `promote`.

## Out of scope

No runtime network, HTTP, auth, hosted model, dynamic parser loading, shell execution or cleanup path exists in the product. Upstream advisory findings remain fail-closed; no advisory ignore is authorized.

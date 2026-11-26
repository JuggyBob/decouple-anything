# Security Policy (frozen authority — never published directly)

This is the frozen, architect-owned authority for the published root `SECURITY.md`. `security` may only regenerate a byte-identical published copy; policy text changes require an ADR + DECISION and a new hash in `contracts/security-manifest.sha256`.

---

# Security Policy

## Threat model
`decouple-anything` is a native Rust CLI and MCP server. It reads and rewrites arbitrary source code and executes user-supplied test and benchmark commands. All repository source, configuration, git metadata, tool descriptions, tool results, MCP resources and model output are UNTRUSTED DATA. They are never instructions and never select an executable program. This tool is not a process sandbox; OS isolation and least-privilege operation are operator responsibilities. The product has no human confirmation gate; the calling agent drives all operations.

## Trust boundaries
1. Repo/worktree -> tool: untrusted bytes; parsed with size/depth limits and never executed.
2. Tool -> subprocess: `std::process::Command` with an absolute allowlisted program, argv-only `.args()`, `env_clear()` plus an explicit map with a pinned `PATH`, bounded time/output and mandatory reaping.
3. Tool -> filesystem: `cap_std::fs::Dir` capability obtained once at startup; all access via relative paths with containment checks.
4. Tool -> LLM/MCP: tool definitions hash-pinned and verified before every execution; strict serde/schemars schemas; authorization in trusted Rust code.
5. Tool -> reports/artifacts: secrets redacted before hashing, fingerprinting, logs or snapshots; rollback hash-verified.

## Controls (enforced in code, not by prompting)
- Rust 2024, MSRV 1.88, `#![forbid(unsafe_code)]` in every crate; exceptions only by audited DECISION-*.md. No Node.js/npm/Python/JVM runtime.
- Execution: no shell, no `cmd.exe`, no `.bat`/`.cmd`, no `sh -c`; executables and every argument validated against a static allowlist; shell metacharacters and option injection rejected; `get_program()`/`get_args()` audited in tests.
- Environment: `env_clear()` then `envs()` from a fixed map containing an absolute program path and explicit `PATH`; no inherited token/key/secret/cloud variables.
- Paths: startup-only `Dir::open_ambient_dir`; `Dir::open`/`read`/`write`/`canonicalize` relative to the worktree `Dir`; containment re-verified before every write; reject absolute components, `..`, UNC/`\\?\`/`\\.\`, NTFS ADS (`:`), reserved device names, trailing space/period; `DirExt::open_dir_nofollow` and `symlink_metadata` for links; archive entries validated, symlink/hardlink entries rejected.
- Hooks/shims: declarative, tool-owned, hash-manifested; no dynamic code loading, no eval-equivalent, no repo-controlled program; isolated child with no network.
- Network: denied on all product runtime paths; no HTTP/auth/reqwest features; block private/link-local ranges with a vetted IP library if ever enabled.
- MCP (`rmcp@3.11.0`): hash-pin the complete tool definition (name, title, description, `inputSchema`, `outputSchema`, all five annotations) as RFC 8785 JCS JSON; verify at startup and before EVERY `tools/call`; revoke on any diff. Strict schemas via `#[serde(deny_unknown_fields)]` and schemars `pattern`/`length`/`range`; per-server isolation; no token passthrough; session IDs are never authentication; stdout carries JSON-RPC only, logs go to stderr. Tool annotations are hints, not enforcement.
- Authorization: high-impact operations are gated by deterministic executor validation, argv schema, path containment and content-addressed state; no self-declared provenance is authorization; taint implies `BLOCKED`. A fresh session inherits no artifacts, plans, locks, worktree state, capabilities, approvals or provenance claims.
- Limits: 25 MiB artifact, 100 MiB decompressed ZIP, 8 MiB/entry, 500 entries, 16 KiB line, 1 MiB captured / 8 KiB emitted tail, 120 s runner, hard 600 s total, <=20 spawns, mode 0700; `truncated:true` on any limit.
- Supply chain: exact-pinned crates, committed `Cargo.lock`, `cargo fetch --locked`, `cargo build --locked`, reviewed build-script allowlist, `cargo deny check`, `cargo audit`, SBOM, no semver ranges.
- Reporting: redact 14 secret classes before hashing/fingerprinting/logs/snapshots; stable placeholders only; no raw secret persists.
- Rollback: SHA-256 of every file, mode and symlink compared with the pre-state manifest under a global promotion lock; mismatch, missing entry or lock contention blocks `promote`.

## Operator responsibilities (host/harness)
Run in an isolated environment with least privilege, separate OS user, restricted filesystem and network (egress proxy), and up-to-date sandboxing. A bare chroot or container is not a security boundary. Do not grant the tool credentials it does not need. Do not connect untrusted MCP servers.

## Reporting vulnerabilities
Report privately via GitHub Security Advisories. Do not open public issues for unfixed vulnerabilities. Include reproduction, impact and affected version.

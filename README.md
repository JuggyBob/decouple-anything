# decouple-anything

**Deterministic monolith decomposition with machine-checkable parity and performance proofs.**

Native Rust CLI + stdio MCP. It takes a monolith, builds a coupling graph, plans seams,
applies them in locked steps, checks behavior parity and statistical performance
equivalence, runs a fail-closed gate, and restores the pre-state byte-for-byte with `undo`.

No human gate. No hosted model. No network on product paths. No shell.

![decouple-anything terminal demo](docs/demo.svg)

*Terminal demo above is built from real captured product output in `reports/cli` — the
JSON envelope is copied verbatim, including its `INCONCLUSIVE` verdict. Nothing in it is
invented.*

Rust edition 2024 · MSRV 1.88 · `#![forbid(unsafe_code)]` · committed `Cargo.lock` ·
contract `v1.0.0`. All repository bytes are treated as untrusted data.

## Why decouple-anything?

- **Proof, not prompts.** Every result is an object-root envelope with `layer`,
  `verdict`, `exitCode`, canonical `status`, `confidence`, `honesty`, `unverified`,
  taint fields and `approvalToken:null`. A verdict/exit mismatch is an internal error.
- **Honest parity.** The parity honesty scope is always
  `same on N recorded cases, not globally`; excluded cases are listed in `unverified`.
  A missing or altered scope is `TAMPERED`.
- **Honest performance.** Statistical equivalence with paired TOST in ABBA blocks,
  nearest-rank p95, discarded warmup, block bootstrap with recorded seed and
  Holm-adjusted α. `p > 0.05` never establishes equivalence.
- **Fail-closed gate.** A total mapping: parity `PARITY` + perf `UNCHANGED|IMPROVED`
  → `PASS`; every other parity verdict → `FAIL_PARITY`; perf `REGRESSED` →
  `FAIL_PERF`; perf `INCONCLUSIVE` → `INCONCLUSIVE`; coupling failure →
  `FAIL_COUPLING`. No flag, config, environment value or token overrides `TAMPERED`
  or `WEAK_LOCK`.
- **Reversible.** Apply works in a locked worktree; `undo` restores file bytes, modes
  and symlinks against the pre-state manifest under a global promotion lock.
- **Local-only and contained.** Rust 2024, exact dependency pins, an absolute-path
  argv-only subprocess grammar with a cleared environment, one capability directory
  for all I/O, fourteen redaction classes, and no runtime download, HTTP, auth or
  hosted-model path.

## Quick start

```sh
cargo build --locked
```

Pin evidence: `rust-toolchain.toml` fixes the exact Rust 1.88 toolchain with
`rustfmt`, `clippy` and `llvm-tools-preview`. Parsers are vendored for offline builds
(`TSLP_OFFLINE=1`, `TSLP_LANGUAGES=javascript,typescript,tsx,python`,
`TSLP_LINK_MODE=static`); after one locked fetch, builds set `CARGO_NET_OFFLINE=true`.

```sh
decouple-anything --help          # canonical help, exits 0 without a result envelope
decouple-anything --version       # package version, exits 0 without a result envelope
```

## The pipeline

```
setup → doctor → init → analyze → cycles → seams → plan → dry-run → apply-step
      → parity-plan → parity-record → parity-check → gate → undo
```

Full canonical command set (`contracts` frozen in `docs/contracts/cli-mcp-contract.json`):

`setup`, `doctor`, `init`, `analyze`, `report`, `cycles`, `seams`, `plan`, `dry-run`,
`apply-step`, `parity-plan`, `parity-record`, `parity-stabilize`, `parity-precheck`,
`parity-check`, `parity-strength`, `parity-holdout`, `parity-postcheck`, `bench`,
`perf-fingerprint`, `perf-baseline-record`, `perf-candidate-measure`, `perf-compare`,
`perf-ci`, `gate`, `undo`, `quarantine`, `promote`, `status`, `metrics`, `export`,
`config`, `mcp`.

Global flags: `--project <RELATIVE_PATH>`, `--config <RELATIVE_PATH>`,
`--format <json|text>`, `--no-color`, `--help`, `--version`. Configuration precedence
is flags > `DECOUPLE_*` environment > project TOML > user TOML > defaults. The flags
`--allow-shell`, `--no-redact`, `--include-pii` and `--allow-local-db` do not exist.

### What a real result looks like

Captured from `reports/cli/w2b/cli-status-json.log`
(`decouple-anything --format json status`):

```json
{"contractVersion":"v1.0.0","layer":"cli","verdict":"INCONCLUSIVE","exitCode":8,"status":"INCONCLUSIVE","confidence":"low","honesty":{"scope":"same on 1 recorded cases, not globally","recordedCases":1},"unverified":[{"caseId":"no-stored-parity-lock","reason":"the single recorded case is this invocation's configuration resolution; no stored parity cases were replayed"}],"data":{"command":"status","config":{"contractVersion":"v1.0.0","format":"json","languages":["javascript","python","typescript"],"posted":false,"redact":true,"stateRelative":".decouple/state","worktreeRelative":".decouple/worktree"},"contractVersion":"v1.0.0","family":"cli","flags":[{"name":"project","value":"."},{"name":"config","value":".decouple/config.toml"},{"name":"format","value":"json"}],"layer":"cli","mcpTool":"status","recordedCases":1},"errors":[],"taintBlocked":false,"requiresFreshSession":false,"approvalToken":null,"posted":false,"truncated":false}
```

That verdict is `INCONCLUSIVE` with exit code `8` because only the invocation's own
configuration resolution was recorded — no stored parity cases were replayed. It is
shown as captured, not relabeled. Full vocabulary and disjoint exit codes are frozen in
`docs/contracts/status-vocabulary.json`:

| Layer | Verdicts and exit codes |
|---|---|
| parity | `PARITY` 0 · `DIFF` 1 · `INCONCLUSIVE` 2 · `STALE` 3 · `TAMPERED` 4 · `WEAK_LOCK` 5 · `BLOCKED` 6 |
| perf | `IMPROVED` 0 · `UNCHANGED` 0 · `REGRESSED` 7 · `INCONCLUSIVE` 8 |
| gate | `PASS` 0 · `FAIL_PARITY` 4 · `FAIL_PERF` 7 · `FAIL_COUPLING` 9 · `INCONCLUSIVE` 8 |
| cli | `DECOUPLED` 0 · `PARITY_FAILED` 4 · `PERF_REGRESSED` 7 · `STRUCTURE_FAILED` 9 · `INCONCLUSIVE` 8 · `BLOCKED` 6 · `NEEDS_INPUT` 2 · `UNSUPPORTED` 3 |

Reserved: `1` internal, `2` usage/config, `3` unsupported/parse, `6` state conflict or
partial apply, `130/143` signals. `PASS`/`FAIL_*`/`DONE`/`SELF_REPORT` are internal
machine tokens; user-facing text uses canonical top-level statuses.

## MCP server

`decouple-anything mcp` serves exactly 16 tools over stdio, in both the legacy
`initialize`/`notifications/initialized` and modern `server/discover` eras:

`status`, `session_open`, `analyze_coupling`, `list_seams`, `plan_step`, `preview_step`,
`apply_step`, `parity_precheck`, `parity_check`, `parity_postcheck`, `perf_baseline`,
`perf_compare`, `gate`, `undo`, `cancel_job`, `export_report`.

There is no `session_status` tool. Stdout is compact NDJSON JSON-RPC only; logs go to
stderr. Resources are `decouple://sessions`, `decouple://status`, and the template
`decouple://sessions/{id}/{view}` with views `coupling`, `plan`, `parity`, `perf`,
`report`. The five advisory prompts are `decouple_start`, `review_plan`,
`parity_triage`, `perf_triage`, `gate_signoff`. The complete ordered tool definitions
are JCS-hashed into `security/tool-manifest.sha256` and checked at startup and before
every call.

### MCP harness configuration

The blocks below use the installed Windows binary path
`C:\Program Files\decouple-anything\decouple-anything.exe`. Substitute the absolute
path of the built binary for your platform; arguments are always `["mcp"]` and the
environment is empty.

**Claude Code / Desktop** — `.mcp.json` or `claude_desktop_config.json`:

```json
{"mcpServers":{"decouple":{"type":"stdio","command":"C:\\Program Files\\decouple-anything\\decouple-anything.exe","args":["mcp"],"env":{}}}}
```

**OpenCode v2** — `opencode.jsonc` (nested form):

```json
{"mcp":{"servers":{"decouple":{"type":"local","command":["C:\\Program Files\\decouple-anything\\decouple-anything.exe","mcp"],"environment":{},"protocol":"auto","codemode":false}}}}
```

**Cursor** — `.cursor/mcp.json`:

```json
{"mcpServers":{"decouple":{"type":"stdio","command":"C:\\Program Files\\decouple-anything\\decouple-anything.exe","args":["mcp"]}}}
```

**Codex** — `.codex/config.toml`:

```toml
[mcp_servers.decouple]
command = "C:\\Program Files\\decouple-anything\\decouple-anything.exe"
args = ["mcp"]
```

Optional VS Code / Cline STDIO entries use the same absolute command and `mcp`
argument. No package-runner invocation is used on any host. The pinned Inspector is a
separate, non-publishable dev job; its process exit codes `4/5/6/10` are not JSON-RPC
error codes.

## Demonstration

A terminal demo rendered from real captured CLI output is at [`docs/demo.svg`](docs/demo.svg).
Its commands and JSON are taken from `reports/cli/w2b/cli-help.log` and
`reports/cli/w2b/cli-status-json.log`; the end-to-end transcript is recorded by the
e2e-verifier handoffs in `handoff/w3` and `handoff/w4`.

## Honest comparison

| Tool | Focus | Runtime | Stars (re-verify before marketing) |
|---|---|---|---|
| shrink-anything | dependency shrink | native | 261 |
| Prime-agentai/refactor-anything | refactor | Python only | 0 |
| rust-anything | Rust refactoring | native | 9,489 |
| Understand-Anything | code understanding | native | 94,333 |
| decouple-anything | module extraction with parity proof | native Rust | new |

Star counts are historical observations, not current claims; re-verify before any
public marketing use.

## Status, limitations and disclosed waivers

Canonical status: **BLOCKED** — only for human-only prerequisites. Product gates G0–G3
are accepted in `orchestration/STATE.md`; G4 is waived; G5 is not performed. Nothing
here relabels a gate as passing.

- **G4 waiver.** G4 waived by owner DECISION 059; clean-copy verification not performed.
  Per `orchestration/DECISION-059.md`, no claim is made that clean-copy `verify-all.sh`
  exited 0, that a fresh final-reviewer certification occurred for G4, that docs
  validation occurred for G4, or that an ownership re-audit occurred for G4. G4 is not
  relabeled `PASS`.
- **Coverage exception.** Per `orchestration/DECISION-034.md`, the single documented
  exception reports core **82.5325%**, parity/gate **33.0354%**, security **97.7237%**,
  perf **89.3015%**. The 95% aggregate and 100% mandated per-file bars were **not met**;
  coverage is **not proven**. G3 is accepted for release-readiness only, with this
  exception disclosed — not as a claim that the coverage criterion passed.
- **Mutation waiver.** Mutation testing permanently waived by owner DECISION-031; no
  cargo mutants invocation is permitted; partial runs archived as PARTIAL, not a passing
  score. Partial runs are preserved at the root `mutants.out` / `mutants.out.old` trees
  and enumerated in `reports/mutation-verifier/w3/mutation-waiver-evidence.sha256`.
  No archived artifact was deleted or modified.
- **Human-only prerequisites remain BLOCKED:** first crates.io publish, signed tag key,
  trusted publisher, branch protection, PVR, and immutable releases. No `v*` tag, GitHub
  Release, crates.io publish or public mutation is authorized by the owner decision
  covering this documentation.
- **Target retention.** Rust artifacts are retained at
  `A:\ToolCache\target\decouple-anything`; no cleanup or deletion is authorized, and
  serialized cleanup is cancelled.

## Security

Report vulnerabilities privately via GitHub Security Advisories. See `SECURITY.md` for
the frozen policy (byte-identical to `docs/contracts/security-policy.md`, sealed by
`contracts/security-manifest.sha256`).

## License

MIT — `Copyright (c) 2026 decouple-anything contributors`.

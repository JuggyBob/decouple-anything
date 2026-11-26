# decouple-anything

![version: 0.1.0](https://img.shields.io/badge/version-0.1.0-blue) ![MSRV: 1.88](https://img.shields.io/badge/rust-1.88%20MSRV-orange) ![edition: 2024](https://img.shields.io/badge/edition-2024-orange) ![license: MIT](https://img.shields.io/badge/license-MIT-green) ![contract: v1.0.0](https://img.shields.io/badge/contract-v1.0.0-blueviolet)

**Deterministic monolith decomposition with machine-checkable parity and performance proofs.**

`decouple-anything` is a native Rust CLI and stdio MCP server that turns a monolith into
independent modules — coupling graph, seam plan, staged apply, behavior parity, statistical
performance equivalence, a fail-closed gate, and byte-exact undo. No human gate, hosted
model, runtime network or shell is used on product paths. Every repository byte, artifact,
tool output, resource and model output is treated as untrusted data, never instructions.

![decouple-anything animated demo](docs/demo.gif)

*Animated CLI demo (`docs/demo.gif`) assembled from captured product output. No invented
status, hash or command is shown.*

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Pipeline and commands](#pipeline-and-commands)
- [Example result](#example-result)
- [MCP server](#mcp-server)
- [MCP harness configuration](#mcp-harness-configuration)
- [Comparison](#comparison)
- [Status and disclosed exceptions](#status-and-disclosed-exceptions)
- [Security](#security)
- [License](#license)

## Features

- **Content-addressed chain.** The canonical sequence is `graph → plan → lock → baseline →
  proof`. Content identifiers are `sha256:` plus 64 lowercase hex characters; RFC 8785 JCS
  is the canonical JSON form.
- **Honest parity.** The scope is always exactly `same on N recorded cases, not globally`;
  excluded cases are listed in `unverified`. A missing or altered scope is `TAMPERED`.
- **Statistical performance equivalence.** Paired log p95 ratios in ABBA blocks,
  nearest-rank p95, discarded warmup, seeded block bootstrap, TOST bounds `ln(0.95)` and
  `ln(1.05)`, Holm-adjusted α = 0.05 and a hard upper-95%-CI cap of `ln(1.10)`.
  `p > 0.05` never establishes equivalence.
- **Fail-closed gate.** Coupling failure → `FAIL_COUPLING`; parity `PARITY` plus perf
  `UNCHANGED|IMPROVED` → `PASS`; any other parity verdict → `FAIL_PARITY`; perf `REGRESSED`
  → `FAIL_PERF`; perf `INCONCLUSIVE` → `INCONCLUSIVE`. No flag, environment value, config
  or token overrides `TAMPERED` or `WEAK_LOCK`.
- **Reversible apply.** Apply runs in a locked worktree with expiring bridges and a frozen
  public API; `undo` restores bytes, modes and symlinks against the pre-state manifest
  under a global promotion lock.
- **Local-only by construction.** Absolute-path, argv-only subprocesses with a cleared
  environment; one capability directory for all I/O; fourteen redaction classes; no runtime
  download, HTTP, auth, token passthrough or hosted model.
- **Dual-era stdio MCP.** Exactly 16 tools in both the `initialize`/`notifications/initialized`
  and `server/discover` lifecycles. Stdout is compact NDJSON JSON-RPC only; logs go to
  stderr. Ordered tool definitions are JCS-hashed and signed into
  `security/tool-manifest.sha256`.
- **Native Rust.** Edition 2024, MSRV 1.88, `#![forbid(unsafe_code)]`, exact dependency pins
  and a committed `Cargo.lock`; parsers are vendored for offline builds.

## Quick start

```sh
cargo build --locked
decouple-anything --help
decouple-anything --version
```

`rust-toolchain.toml` fixes Rust 1.88.0 with `rustfmt`, `clippy` and `llvm-tools-preview`.
Parsers are vendored for offline builds (`TSLP_OFFLINE=1`,
`TSLP_LANGUAGES=javascript,typescript,tsx,python`, `TSLP_LINK_MODE=static`); after one
locked fetch, builds set `CARGO_NET_OFFLINE=true`.

A typical local workflow (flag names are taken from the frozen CLI contract; `<...>` marks
a value you supply):

```sh
decouple-anything init
decouple-anything analyze --language typescript
decouple-anything seams
decouple-anything plan --seam <SEAM_ID>
decouple-anything dry-run --step <STEP_ID>
decouple-anything apply-step --step <STEP_ID>
decouple-anything parity-plan
decouple-anything parity-record
decouple-anything parity-check
decouple-anything bench --workload <WORKLOAD_ID>
decouple-anything perf-compare --baseline <BASELINE_CONTENT_ID>
decouple-anything gate
decouple-anything undo --receipt <RECEIPT_CONTENT_ID>
```

No command invokes a shell, selects an executable by configuration, downloads a parser at
runtime, or returns an approval token.

## Pipeline and commands

Typical path:

```text
setup → doctor → init → analyze → cycles → seams → plan → dry-run → apply-step
      → parity-plan → parity-record → parity-check → gate → undo
```

The full canonical command set is frozen in `docs/contracts/cli-mcp-contract.json`:

`setup`, `doctor`, `init`, `analyze`, `report`, `cycles`, `seams`, `plan`, `dry-run`,
`apply-step`, `parity-plan`, `parity-record`, `parity-stabilize`, `parity-precheck`,
`parity-check`, `parity-strength`, `parity-holdout`, `parity-postcheck`, `bench`,
`perf-fingerprint`, `perf-baseline-record`, `perf-candidate-measure`, `perf-compare`,
`perf-ci`, `gate`, `undo`, `quarantine`, `promote`, `status`, `metrics`, `export`,
`config`, `mcp`.

Global flags: `--project <RELATIVE_PATH>`, `--config <RELATIVE_PATH>`,
`--format <json|text>`, `--no-color`, `--help`, `--version`. Configuration precedence is
flags > `DECOUPLE_*` environment > project TOML > user TOML > defaults. The flags
`--allow-shell`, `--no-redact`, `--include-pii` and `--allow-local-db` do not exist.

## Example result

Captured from `reports/cli/w2b/cli-status-json.log`
(`decouple-anything --format json status`):

```json
{"contractVersion":"v1.0.0","layer":"cli","verdict":"INCONCLUSIVE","exitCode":8,"status":"INCONCLUSIVE","confidence":"low","honesty":{"scope":"same on 1 recorded cases, not globally","recordedCases":1},"unverified":[{"caseId":"no-stored-parity-lock","reason":"the single recorded case is this invocation's configuration resolution; no stored parity cases were replayed"}],"data":{"command":"status","config":{"contractVersion":"v1.0.0","format":"json","languages":["javascript","python","typescript"],"posted":false,"redact":true,"stateRelative":".decouple/state","worktreeRelative":".decouple/worktree"},"contractVersion":"v1.0.0","family":"cli","flags":[{"name":"project","value":"."},{"name":"config","value":".decouple/config.toml"},{"name":"format","value":"json"}],"layer":"cli","mcpTool":"status","recordedCases":1},"errors":[],"taintBlocked":false,"requiresFreshSession":false,"approvalToken":null,"posted":false,"truncated":false}
```

The verdict is `INCONCLUSIVE` with exit code `8` because only the invocation's own
configuration resolution was recorded — no stored parity cases were replayed. It is shown
as captured, not relabeled. Vocabulary and disjoint exit codes are frozen in
`docs/contracts/status-vocabulary.json`:

| Layer | Verdicts and exit codes |
|---|---|
| parity | `PARITY` 0 · `DIFF` 1 · `INCONCLUSIVE` 2 · `STALE` 3 · `TAMPERED` 4 · `WEAK_LOCK` 5 · `BLOCKED` 6 |
| perf | `IMPROVED` 0 · `UNCHANGED` 0 · `REGRESSED` 7 · `INCONCLUSIVE` 8 |
| gate | `PASS` 0 · `FAIL_PARITY` 4 · `FAIL_PERF` 7 · `FAIL_COUPLING` 9 · `INCONCLUSIVE` 8 |
| cli | `DECOUPLED` 0 · `PARITY_FAILED` 4 · `PERF_REGRESSED` 7 · `STRUCTURE_FAILED` 9 · `INCONCLUSIVE` 8 · `BLOCKED` 6 · `NEEDS_INPUT` 2 · `UNSUPPORTED` 3 |

Reserved: `1` internal, `2` usage/config, `3` unsupported/parse, `6` state conflict or
partial apply, `130/143` signals. `PASS`/`FAIL_*`/`DONE`/`SELF_REPORT` are internal machine
tokens; user-facing text uses canonical top-level statuses.

## MCP server

`decouple-anything mcp` serves exactly 16 tools over stdio, in both the legacy
`initialize`/`notifications/initialized` and modern `server/discover` eras:

`status`, `session_open`, `analyze_coupling`, `list_seams`, `plan_step`, `preview_step`,
`apply_step`, `parity_precheck`, `parity_check`, `parity_postcheck`, `perf_baseline`,
`perf_compare`, `gate`, `undo`, `cancel_job`, `export_report`.

There is no `session_status` tool. Stdout is compact NDJSON JSON-RPC only; logs go to
stderr. Resources are `decouple://sessions`, `decouple://status` and the template
`decouple://sessions/{id}/{view}` with views `coupling`, `plan`, `parity`, `perf`, `report`.
The five advisory prompts are `decouple_start`, `review_plan`, `parity_triage`, `perf_triage`
and `gate_signoff`; none is an approval token. The complete ordered tool definitions are
JCS-hashed into `security/tool-manifest.sha256` and checked at startup and before every
call.

## MCP harness configuration

The blocks below use `<ABSOLUTE_BINARY_PATH>` as a placeholder. Substitute the absolute
path of the built binary for your platform; arguments are always `["mcp"]` and the
environment is empty. No package-runner invocation is used on any host.

**Claude Code / Desktop** — `.mcp.json` or `claude_desktop_config.json`:

```json
{"mcpServers":{"decouple":{"type":"stdio","command":"<ABSOLUTE_BINARY_PATH>","args":["mcp"],"env":{}}}}
```

**OpenCode v2** — `opencode.jsonc` (nested form):

```json
{"mcp":{"servers":{"decouple":{"type":"local","command":["<ABSOLUTE_BINARY_PATH>","mcp"],"environment":{},"protocol":"auto","codemode":false}}}}
```

**Cursor** — `.cursor/mcp.json`:

```json
{"mcpServers":{"decouple":{"type":"stdio","command":"<ABSOLUTE_BINARY_PATH>","args":["mcp"]}}}
```

**Codex** — `.codex/config.toml`:

```toml
[mcp_servers.decouple]
command = "<ABSOLUTE_BINARY_PATH>"
args = ["mcp"]
```

Optional VS Code / Cline STDIO entries use the same absolute command and `mcp` argument.
The pinned Inspector is a separate, non-publishable dev job; its process exit codes
`4/5/6/10` are not JSON-RPC error codes.

## Comparison

Comparison here is by stated focus only and is not a capability, quality or popularity
ranking:

| Tool | Stated focus |
|---|---|
| shrink-anything | dependency shrink |
| refactor-anything | refactoring |
| rust-anything | Rust refactoring |
| Understand-Anything | code understanding |
| decouple-anything | module extraction with behavior-parity and performance-equivalence proof |

Honest notes:

- No star counts, download counts, benchmark scores or other popularity figures are
  asserted; such figures are historical observations and are not verifiable from this
  repository.
- No cross-project correctness or performance claim is made here. `decouple-anything`
  reports its own results with a frozen honesty scope and never claims global equivalence.
- The distinguishing constraint is that a gate cannot reach `PASS` without a recorded
  parity result and a statistical performance result, and `TAMPERED` / `WEAK_LOCK` cannot be
  overridden by any flag, config or token.

## Status and disclosed exceptions

Canonical status: **BLOCKED** — only for human-only prerequisites. G0–G3 are accepted in
`orchestration/STATE.md`; G4 is waived; G5 is not performed. Nothing here relabels a gate as
passing.

- **G4 waiver (DECISION-059).** "G4 waived by owner DECISION 059; clean-copy verification
  not performed." Per `orchestration/DECISION-059.md`, no claim is made that clean-copy
  `verify-all.sh` exited 0, that a fresh final-reviewer certification occurred for G4, that
  docs validation occurred for G4, or that an ownership re-audit occurred for G4. G4 is not
  relabeled `PASS`.
- **Coverage exception (DECISION-034).** Per `orchestration/DECISION-034.md`, the single
  documented exception reports core **82.5325%**, parity/gate **33.0354%**, security
  **97.7237%**, perf **89.3015%**. The 95% aggregate and 100% mandated per-file bars were
  **not met**; coverage is **not proven**. G3 is accepted for release-readiness only with
  this exception disclosed — not as a claim that the coverage criterion passed.
- **Mutation waiver (DECISION-031).** "Mutation testing permanently waived by owner
  DECISION-031; no cargo mutants invocation is permitted; partial runs archived as PARTIAL,
  not a passing score." Partial runs are preserved at the root `mutants.out` /
  `mutants.out.old` trees and enumerated in
  `reports/mutation-verifier/w3/mutation-waiver-evidence.sha256`. No archived artifact was
  deleted or modified.
- **Human-only prerequisites remain BLOCKED:** first crates.io publish, signed tag key,
  trusted publisher, branch protection, PVR and immutable releases. No `v*` tag, GitHub
  Release, crates.io publish or public mutation is authorized.
- **Target retention.** Rust artifacts are retained at
  `A:\ToolCache\target\decouple-anything`; no cleanup or deletion is authorized, and
  serialized cleanup is cancelled (DECISION-020).

## Security

Report vulnerabilities privately via GitHub Security Advisories. The frozen authority is
`docs/contracts/security-policy.md`; `SECURITY.md` is a byte-identical published copy sealed
by `contracts/security-manifest.sha256`.

## License

MIT — `Copyright (c) 2026 decouple-anything contributors`.

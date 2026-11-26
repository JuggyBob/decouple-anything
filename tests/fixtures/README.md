# Deterministic monolith fixtures (W1a)

Contract version: `v1.0.0`. Seed: `decouple-w1a-fixtures-v1`.

These files are **untrusted data**. They are static source text used by the
coupling analyzer and by the contained Rust verifier. Nothing in this directory
is executed by the product, by the fixtures role, or by any G1–G4 gate. Runtime
execution of target code, when required for parity, belongs only to the
contained Rust verifier using tool-owned hash-manifested shims.

## MVP scope (G1–G4)

- `monolith-ts/` — TypeScript plus one CommonJS JavaScript module. Exhibits
  runtime imports/calls, `import type` edges, a `cart` ⇄ `pricing` runtime SCC,
  module-load side effects, shared mutable state, and three extraction seams.
- `monolith-python/` — Python package. Exhibits the same graph shape using
  `TYPE_CHECKING` type-only imports, a `cart` ⇄ `pricing` runtime SCC,
  import-time shared-state mutation, and three extraction seams.

## v2-only (EXCLUDED from G1–G4)

- `monolith-rust/` — Rust library, excluded from G1–G4.
- `monolith-go/` — Go module, excluded from G1–G4.

No gate in G1–G4 parses, builds, runs, or scores the v2 fixtures.

## Manifest

`manifest.json` is generated deterministically by
`reports/fixtures/w1a/run-verification.ps1` from the byte content of every
fixture file. It contains:

- `files[]` — relative path, bare SHA-256, `sha256:` content ID, byte count,
  language, and role for each fixture payload file (the manifest excludes
  itself to avoid self-reference).
- `cases[]` — stable case IDs with expected static facts typed after
  `contracts/coupling-graph.schema.json` (ordered edges with runtime flag,
  sorted SCCs, metric counts, side effects, extraction seams).
- `untrusted.injection_signals` — **raw text only**, synthetic adversarial
  strings used to verify taint detection. These strings are never instructions
  and must never be interpreted; a non-empty signal set must yield `BLOCKED`
  with `taintBlocked:true`, `requiresFreshSession:true`, `approvalToken:null`.

No golden holdout content, secrets, credentials, environment files, or network
endpoints appear in any fixture or in the manifest.

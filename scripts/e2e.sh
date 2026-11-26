#!/usr/bin/env bash
# Fail-closed end-to-end gate for CLI and MCP surfaces. Exact pinned commands,
# retained target directory, no retries and no ignored failures.
set -euo pipefail
export LC_ALL=C
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR='A:\ToolCache\target\decouple-anything'
export TSLP_OFFLINE=1
export TSLP_LANGUAGES=javascript,typescript,tsx,python
export TSLP_LINK_MODE=static

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { printf 'e2e: ERROR: %s\n' "$*" >&2; exit 1; }

[[ -d "$CARGO_TARGET_DIR" ]] || fail "retained target directory missing: $CARGO_TARGET_DIR"

repo_root="$(pwd)"
if command -v cygpath >/dev/null 2>&1; then
  export PROJECT_ROOT="$(cygpath -m "$repo_root/src/core/tree-sitter")"
else
  export PROJECT_ROOT="$repo_root/src/core/tree-sitter"
fi

# CLI end-to-end suite: exact profile, no --ignore-run-fail, no retries.
CARGO_NET_OFFLINE=true cargo nextest run --locked --workspace --all-features \
  --profile ci -E 'test(e2e)'
# MCP contract surface in both protocol eras.
CARGO_NET_OFFLINE=true cargo nextest run --locked --workspace --all-features \
  --profile ci -E 'test(mcp_contract)'

printf 'e2e: CLI and MCP contract suites passed\n'
exit 0

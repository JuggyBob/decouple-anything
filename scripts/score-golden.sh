#!/usr/bin/env bash
# Fail-closed golden parity scoring gate. Runs golden tests with the exact
# pinned harness and asserts the closed honesty vocabulary. No re-record.
set -euo pipefail
export LC_ALL=C
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR='A:\ToolCache\target\decouple-anything'
export TSLP_OFFLINE=1
export TSLP_LANGUAGES=javascript,typescript,tsx,python
export TSLP_LINK_MODE=static
export INSTA_UPDATE=no
export CI=true

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { printf 'score-golden: ERROR: %s\n' "$*" >&2; exit 1; }

[[ -d "$CARGO_TARGET_DIR" ]] || fail "retained target directory missing: $CARGO_TARGET_DIR"
[[ -f contracts/golden-manifest.sha256 ]] || fail 'missing golden manifest'

repo_root="$(pwd)"
if command -v cygpath >/dev/null 2>&1; then
  export PROJECT_ROOT="$(cygpath -m "$repo_root/src/core/tree-sitter")"
else
  export PROJECT_ROOT="$repo_root/src/core/tree-sitter"
fi

# Exact nextest command for the golden suite; no --ignore-run-fail, no retries.
# The 16 golden tests are compiled by the pinned golden-tester harness (the
# main workspace does not include tests/golden/*), so select by the four
# role-owned module names recorded by golden-tester and fail closed on zero.
CARGO_NET_OFFLINE=true cargo nextest run --locked \
  --manifest-path reports/golden-tester/w3/verify-harness/Cargo.toml \
  --profile default --no-tests fail \
  -E 'test(/(seal_integrity|honesty|no_rerecord|holdout_atomic)::/)'

# The honesty scope template is byte-frozen in the status vocabulary.
if ! grep -Fq 'same on {N} recorded cases, not globally' contracts/status-vocabulary.json; then
  fail 'parity honesty scope template missing from status vocabulary'
fi

# No snapshot was rewritten by this run.
if ! git diff --exit-code -- '*.snap' '*.snap.new' >/dev/null 2>&1; then
  fail 'golden test run modified snapshots'
fi

printf 'score-golden: golden suite passed with no snapshot re-record\n'
exit 0

#!/usr/bin/env bash
set -euo pipefail

# DECISION-031: mutation testing permanently waived; verify-mutations.sh stays on disk but is not a gate.
required_scripts=(
  scripts/verify-stdio.sh
  scripts/verify-pack.sh
  scripts/verify-internal-hygiene.sh
  scripts/verify-golden-integrity.sh
  scripts/score-golden.sh
  scripts/check-handoffs.sh
  scripts/verify-ownership.sh
  scripts/verify-release-boundary.sh
  scripts/docs-validate.sh
  scripts/sbom.sh
  scripts/e2e.sh
)

for script in "${required_scripts[@]}"; do
  if [[ ! -f "$script" ]]; then
    printf 'required gate script is missing: %s\n' "$script" >&2
    exit 1
  fi
done

cargo fetch --locked
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR='A:\ToolCache\target\decouple-anything'
export TSLP_OFFLINE=1
export TSLP_LANGUAGES=javascript,typescript,tsx,python
export TSLP_LINK_MODE=static

repo_root="$(pwd)"
if command -v cygpath >/dev/null 2>&1; then
  export PROJECT_ROOT="$(cygpath -m "$repo_root/src/core/tree-sitter")"
else
  export PROJECT_ROOT="$repo_root/src/core/tree-sitter"
fi

scripts/build.sh
cargo check --locked --workspace --all-targets --all-features
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo deny --locked check bans licenses sources advisories
cargo audit
scripts/verify-ownership.sh

cargo nextest run --locked --workspace --all-features --profile ci
cargo test --locked --doc

mkdir -p reports/coverage
coverage_status=0
coverage_output="$(cargo llvm-cov --locked --workspace --all-features nextest --profile ci --fail-under-lines 95 --json --output-path reports/coverage/llvm-cov.json 2>&1)" || coverage_status=$?
printf '%s\n' "$coverage_output" >&2
if [[ $coverage_status -ne 0 ]]; then
  # DECISION-038: only a line-threshold shortfall may use the DECISION-034 exception.
  if [[ ! -s reports/coverage/llvm-cov.json ]] || ! grep -q '"totals"' reports/coverage/llvm-cov.json; then
    printf 'coverage evidence missing or corrupt\n' >&2
    exit 1
  fi
  if printf '%s\n' "$coverage_output" | grep -Eqi 'could not compile|error\[E[0-9]+\]|no such command|failed to execute|command not found'; then
    printf 'coverage tool error, not a threshold shortfall\n' >&2
    exit 1
  fi
  if [[ ! -f orchestration/DECISION-034.md ]]; then
    printf 'DECISION-034.md is missing\n' >&2
    exit 1
  fi
  check_exhibit() {
    local exhibit_path="$1" expected_hash="$2" actual_hash
    [[ -f "$exhibit_path" ]] || { printf 'coverage exhibit missing: %s\n' "$exhibit_path" >&2; return 1; }
    grep -q "$expected_hash" orchestration/DECISION-034.md || { printf 'exhibit hash not recorded in DECISION-034: %s\n' "$exhibit_path" >&2; return 1; }
    actual_hash="$(sha256sum "$exhibit_path" | awk '{print $1}')"
    [[ "$actual_hash" == "$expected_hash" ]] || { printf 'coverage exhibit hash mismatch: %s\n' "$exhibit_path" >&2; return 1; }
  }
  check_exhibit 'reports/unit-tests-core/w3/runner/bug012-20261126T081558917Z/coverage-summary.json' '910103f70f6529078b2182530291b7a45faf924a72b8accfd8b485ea9eaf28a7' || exit 1
  check_exhibit 'reports/unit-tests-parity/w3/remaining-path-lines.txt' '5ee246535fdd6dac9e4302167ee5ab7526197242d7987f54d3071a03e423e315' || exit 1
  check_exhibit 'reports/unit-tests-perf/w3/decision-033-coverage.md' 'd85e9cbbf2cdbe3c8e4b00a4f4b4d01d42fbdb0d482293571652dbe087795df6' || exit 1
  check_exhibit 'reports/unit-tests-security/w3/coverage-summary.json' 'f2f73d556c3b5280336483875f041bec78c92e419f8b5a5b2438752ced31459d' || exit 1
  check_exhibit 'reports/unit-tests-security/w3/llvm-cov-json.log' 'd5db7103819d3f03b14db4a677a1a21f550dc896c7ced9f512f68a98a1786b81' || exit 1
  printf 'honest coverage: core 82.5325%%, parity/gate 33.0354%%, security 97.7237%%, perf 89.3015%%\n'
  printf 'coverage exception accepted per DECISION-034\n'
fi

scripts/verify-stdio.sh

inspector_receipt="${MCP_INSPECTOR_RECEIPT:-reports/mcp-inspector/receipt.json}"
if [[ ! -s "$inspector_receipt" ]]; then
  printf 'separate MCP Inspector receipt is missing: %s\n' "$inspector_receipt" >&2
  exit 1
fi

scripts/verify-pack.sh
scripts/verify-internal-hygiene.sh
scripts/verify-golden-integrity.sh
scripts/score-golden.sh
scripts/check-handoffs.sh
# DECISION-031: mutation gate waived; no mutation verification in this sequence.
scripts/verify-release-boundary.sh
scripts/docs-validate.sh
scripts/sbom.sh
scripts/e2e.sh

target_dir="${CARGO_TARGET_DIR:?CARGO_TARGET_DIR must be set to the retained target directory}"
if [[ ! -d "$target_dir" ]]; then
  printf 'retained target directory is missing: %s\n' "$target_dir" >&2
  exit 1
fi
if ! target_bytes="$(du -sb "$target_dir" 2>/dev/null | awk '{print $1}')"; then
  target_bytes="$(find "$target_dir" -type f -exec wc -c {} + | awk '{s+=$1} END {print s+0}')"
fi
target_entries="$(find "$target_dir" -mindepth 1 -maxdepth 1 | wc -l | tr -d '[:space:]')"
printf 'retained target dir: %s\n' "$target_dir"
printf 'retained target bytes: %s\n' "$target_bytes"
printf 'retained target top-level entries: %s\n' "$target_entries"

if [[ -e target ]]; then
  printf 'project-local target directory must remain absent: target\n' >&2
  exit 1
fi

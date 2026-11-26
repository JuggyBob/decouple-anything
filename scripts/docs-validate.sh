#!/usr/bin/env bash
# Fail-closed G4 public-docs and .github validation. No network, no product
# execution, no Node/npm/Python. POSIX shell tools only.
set -euo pipefail
export LC_ALL=C

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

errors=0
fail() { printf 'docs-validate: ERROR: %s\n' "$*"; errors=$((errors + 1)); }

required=(
  README.md CHANGELOG.md CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md
  .github/PULL_REQUEST_TEMPLATE.md .github/VULNERABILITY_REPORT.yml
  .github/CODEOWNERS .github/dependabot.yml
  .github/ISSUE_TEMPLATE/bug_report.yml .github/ISSUE_TEMPLATE/feature_request.yml
  .github/workflows/ci.yml .github/workflows/docs.yml .github/workflows/release.yml
  .github/workflows/nightly.yml .github/workflows/security.yml
)
missing=0
for path in "${required[@]}"; do
  if [[ ! -f "$path" ]]; then fail "missing required docs file: $path"; missing=1; fi
done
if [[ "$missing" -ne 0 ]]; then
  printf 'docs-validate: BLOCKED (required files missing)\n'
  exit 1
fi
for path in "${required[@]}"; do
  [[ -s "$path" ]] || fail "empty docs file: $path"
done

# Frozen published security policy must stay byte-identical to its authority.
if ! cmp -s SECURITY.md docs/contracts/security-policy.md; then
  fail "SECURITY.md is not byte-identical to docs/contracts/security-policy.md"
fi
policy_hash=$(sha256sum docs/contracts/security-policy.md | awk '{print $1}')
[[ "$policy_hash" == a1e296bdf4bc9c076769bc6aa90dfdafb8d3d7778027b5769d61b2e22cbd02e3 ]] || fail "frozen security policy hash mismatch"

# No placeholders in any validated file.
placeholder_re='(TODO|TBD|FIXME|XXX|PLACEHOLDER|lorem ipsum|<insert|coming soon|WIP|Implement me|Your Name|example\.com|changeme)'
for path in "${required[@]}"; do
  if grep -Ein "$placeholder_re" "$path" >/dev/null 2>&1; then
    fail "placeholder token in $path"
  fi
done

# No forbidden product commands in public docs (SECURITY.md is frozen prose).
forbidden_re='(^|[[:space:]`])(npx|npm[[:space:]]+(install|i|run)|node[[:space:]]+-|python3?[[:space:]]+-|cargo[[:space:]]+clean|rm[[:space:]]+-rf|curl[[:space:]]*\||wget|sudo|eval)([[:space:]`]|$|;)'
for path in "${required[@]}"; do
  [[ "$path" == "SECURITY.md" ]] && continue
  if grep -Ein "$forbidden_re" "$path" >/dev/null 2>&1; then
    fail "forbidden command token in $path"
  fi
done

# Product CI workflows are Node-free; Node Inspector is a separate dev job only.
for wf in ci docs release nightly; do
  if grep -Ein '(npx|npm|node|python|yarn|pnpm)' ".github/workflows/$wf.yml" >/dev/null 2>&1; then
    fail "product workflow $wf.yml is not Node-free"
  fi
done

# README must carry the four primary MCP harness blocks and no npx.
if grep -Ein 'npx' README.md >/dev/null 2>&1; then fail "README must not use npx"; fi
for harness in 'Claude Code' 'OpenCode' 'Cursor' 'Codex'; do
  grep -Fq "$harness" README.md || fail "README missing harness block: $harness"
done

# Every workflow runs with an explicit bash shell on any Windows runner.
for wf in ci docs release nightly security; do
  if grep -Eq 'runs-on:[[:space:]]*windows' ".github/workflows/$wf.yml"; then
    grep -Eq 'shell:[[:space:]]*bash' ".github/workflows/$wf.yml" || fail "$wf.yml Windows runner lacks shell: bash"
  fi
done

if [[ "$errors" -ne 0 ]]; then
  printf 'docs-validate: BLOCKED (%d violations)\n' "$errors"
  exit 1
fi
printf 'docs-validate: %d required docs and .github files validated; no placeholders or forbidden commands\n' "${#required[@]}"
exit 0

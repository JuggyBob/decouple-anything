#!/usr/bin/env bash
# Fail-closed G0 internal hygiene audit. Never emits secret file contents.
set -euo pipefail
export LC_ALL=C

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

errors=0
fail() { printf 'internal-hygiene: ERROR: %s\n' "$*"; errors=$((errors + 1)); }

for required in AGENTS.md .gitignore docs/contracts/security-policy.md contracts/security-manifest.sha256; do
  [[ -f "$required" ]] || fail "missing required hygiene input: $required"
done
if [[ ! -f AGENTS.md || ! -f .gitignore || ! -f docs/contracts/security-policy.md || ! -f contracts/security-manifest.sha256 ]]; then
  printf 'internal-hygiene: BLOCKED (required inputs missing)\n'
  exit 1
fi

if ! git rev-parse --is-inside-work-tree | grep -Fxq true; then
  fail "Internal is not a Git worktree"
fi

# The frozen mandate is the entire required .gitignore block. Comparing the
# extracted block hash to the file hash enforces byte equality, including EOLs.
block_count=$(awk '/^```gitignore\r?$/ {n++} END {print n+0}' AGENTS.md)
[[ "$block_count" -eq 1 ]] || fail "AGENTS.md must contain exactly one mandated .gitignore block"
expected_ignore_hash=$(awk '
  /^```gitignore\r?$/ {inside=1; next}
  inside && /^```\r?$/ {exit}
  inside {print}
' AGENTS.md | sha256sum | awk '{print $1}')
expected_ignore_bytes=$(awk '
  /^```gitignore\r?$/ {inside=1; next}
  inside && /^```\r?$/ {exit}
  inside {print}
' AGENTS.md | wc -c)
expected_ignore_bytes=${expected_ignore_bytes//[[:space:]]/}
actual_prefix_hash=$(head -c "$expected_ignore_bytes" .gitignore | sha256sum | awk '{print $1}')
[[ "$expected_ignore_hash" == "$actual_prefix_hash" ]] || fail ".gitignore does not begin with the byte-identical AGENTS.md section 4 mandate"

policy_hash=$(sha256sum docs/contracts/security-policy.md | awk '{print $1}')
[[ "$policy_hash" == a1e296bdf4bc9c076769bc6aa90dfdafb8d3d7778027b5769d61b2e22cbd02e3 ]] || fail "frozen security policy hash mismatch"
manifest_lines=$(awk 'NF {n++} END {print n+0}' contracts/security-manifest.sha256)
[[ "$manifest_lines" -eq 1 ]] || fail "security manifest must contain exactly one non-empty line"
manifest_record=$(awk 'NF {sub(/\r$/, ""); print}' contracts/security-manifest.sha256)
[[ "$manifest_record" == 'a1e296bdf4bc9c076769bc6aa90dfdafb8d3d7778027b5769d61b2e22cbd02e3  docs/contracts/security-policy.md' ]] || fail "security manifest record mismatch"
if [[ -f SECURITY.md ]]; then
  if ! cmp -s SECURITY.md docs/contracts/security-policy.md; then
    fail "published SECURITY.md is not byte-identical to the frozen policy"
  fi
else
  printf 'internal-hygiene: BOOTSTRAP_MISSING SECURITY.md\n'
fi

# Only names are inspected. Secret contents are never read or printed.
while IFS= read -r -d '' path; do
  case "$path" in
    .vscode/settings.json) ;;
    AGENTS.md|FINAL_BUILD_PROMPT.md|CONTRACTS.md|OWNERS.md|opencode.jsonc|.opencode/*|docs/adr/*|docs/contracts/*|contracts/holdouts/*|contracts/receipts/*|orchestration/*|requests/*|handoff/*|reports/*|.decouple/*|target/*|coverage/*|*.log|*.pdb|*.dylib|*.so|*.dll|*.rlib|*.rmeta|*.crate|*.tar|*.tar.gz|*.tgz|*.tar.zst|*.zip|*.profraw|*.profdata|*.gcda|*.gcno|*.tmp|*.bak|*.orig|*.rej|*.rs.bk|*.pem|*.key|*.p12|*.pfx|*.jks|*.keystore|*.kdbx|*.token|*.secret|credentials*.json|.DS_Store|Thumbs.db|.idea/*|.vscode/*|.ssh/*|.aws/*|.npmrc|.pypirc|.netrc|.git-credentials|id_rsa*|id_ed25519*)
      fail "private, secret, or runtime-artifact path is tracked: $path"
      ;;
    .env|.env.*)
      if [[ "$path" != .env.example ]]; then fail "secret environment path is tracked: $path"; fi
      ;;
  esac
done < <(git ls-files -z)

configs=(Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml .config/nextest.toml clippy.toml deny.toml contracts/security-manifest.sha256)
for path in "${configs[@]}"; do
  if [[ -n $(git ls-files -- "$path") ]]; then
    printf 'internal-hygiene: TRACKED %s\n' "$path"
  elif [[ -f "$path" ]]; then
    printf 'internal-hygiene: BOOTSTRAP_UNTRACKED %s\n' "$path"
  else
    printf 'internal-hygiene: BOOTSTRAP_MISSING %s\n' "$path"
  fi
done

if [[ "$errors" -ne 0 ]]; then
  printf 'internal-hygiene: BLOCKED (%d violations)\n' "$errors"
  exit 1
fi
printf 'internal-hygiene: frozen ignore block, security seal, tracked-path boundary, and bootstrap config state are consistent\n'

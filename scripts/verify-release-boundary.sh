#!/usr/bin/env bash
# Fail-closed Release boundary audit (DECISION-011 exact-path grant).
# Read-only by construction: no command here writes to Release, mutates a
# worktree, cleans a target, retries, ignores a failure or touches repro-anything.
set -euo pipefail
export LC_ALL=C

RELEASE_WIN='A:\Projects\Active\decouple-anything\Release'
INTERNAL_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

fail() {
  printf 'release-boundary: %s\n' "$*" >&2
  exit 9
}

# A missing Release is a usage/configuration outcome, never a pass and never
# an implicit authorization to create or write the mirror.
if [[ ! -d "$RELEASE_WIN" ]]; then
  printf 'release-boundary: Release directory missing: %s\n' "$RELEASE_WIN" >&2
  exit 2
fi

RELEASE_PATH=$(cygpath -u "$RELEASE_WIN")
[[ -d "$RELEASE_PATH" ]] || fail "Release path does not resolve: $RELEASE_WIN"
cd "$INTERNAL_ROOT"

# Deterministic content hash of a boundary tree. Excludes .git so that local
# ref churn cannot be mistaken for a published-file change. Reads bytes only.
boundary_hash() {
  local root=$1
  (
    cd "$root"
    find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 -r sha256sum
  ) | sha256sum | awk '{print $1}'
}

release_before=$(boundary_hash "$RELEASE_PATH")

# Published mirror must be a clean, readable Git worktree.
release_status=$(git -C "$RELEASE_PATH" status --porcelain 2>/dev/null) || fail 'git status --porcelain failed in Release'
[[ -z "$release_status" ]] || fail "Release working tree is not clean: $release_status"
release_head=$(git -C "$RELEASE_PATH" rev-parse HEAD 2>/dev/null) || fail 'git rev-parse HEAD failed in Release'

# Frozen never-published path families and secret filename classes. Only names
# are inspected; file contents are never printed.
internal_re='^(AGENTS\.md|FINAL_BUILD_PROMPT\.md|CONTRACTS\.md|OWNERS\.md|opencode\.jsonc|docs/adr/|docs/contracts/|contracts/holdouts/|contracts/receipts/|orchestration/|handoff/|reports/|requests/|\.opencode/|\.decouple/)'
secret_re='(^|/)\.env($|\.)|(^|/)credentials[^/]*\.json$|\.(pem|key|p12|pfx|jks|keystore|kdbx|token|secret)$|(^|/)id_(rsa|ed25519)($|_)'

mapfile -d '' -t tracked < <(git -C "$RELEASE_PATH" ls-files -z) || fail 'git ls-files failed in Release'
for path in "${tracked[@]}"; do
  [[ "$path" =~ $internal_re ]] && fail "internal path tracked in Release: $path"
  [[ "$path" =~ $secret_re ]] && fail "secret filename tracked in Release: $path"
done

# Staged boundary, when supplied by the sync principal, is audited by the same
# name filters and hashed. Absence of SYNC_STAGE is not a bypass: the Release
# hash is always computed and compared below.
stage_hash='none'
if [[ -n "${SYNC_STAGE:-}" ]]; then
  stage_path=$(cygpath -u "$SYNC_STAGE")
  [[ -d "$stage_path" ]] || fail "SYNC_STAGE directory missing: $SYNC_STAGE"
  mapfile -d '' -t staged < <(cd "$stage_path" && find . -path ./.git -prune -o -type f -print0) || fail 'SYNC_STAGE enumeration failed'
  for path in "${staged[@]}"; do
    relative=${path#./}
    [[ "$relative" =~ $internal_re ]] && fail "internal path in SYNC_STAGE: $relative"
    [[ "$relative" =~ $secret_re ]] && fail "secret filename in SYNC_STAGE: $relative"
  done
  stage_hash=$(boundary_hash "$stage_path")
fi

# If an accepted Internal SHA is supplied, Release HEAD must match it or the
# locally known default branch. No fetch, network or external mutation occurs.
accepted=${DECOUPLE_ACCEPTED_SHA:-}
if [[ -n "$accepted" && "$release_head" != "$accepted" ]]; then
  default_head=''
  if default_ref=$(git -C "$RELEASE_PATH" symbolic-ref --quiet --short refs/remotes/origin/HEAD 2>/dev/null); then
    default_head=$(git -C "$RELEASE_PATH" rev-parse "${default_ref}^{commit}" 2>/dev/null) || fail "cannot resolve default branch $default_ref"
  fi
  [[ "$release_head" == "$default_head" ]] || fail "Release HEAD $release_head is neither accepted SHA nor default branch"
fi

# Hash again after every read. Any mutation during verification fails closed.
release_after=$(boundary_hash "$RELEASE_PATH")
[[ "$release_after" == "$release_before" ]] || fail 'Release boundary hash changed during verification'

printf 'release-boundary: PASS releaseHead=%s releaseHash=%s stageHash=%s trackedFiles=%d\n' \
  "$release_head" "$release_before" "$stage_hash" "${#tracked[@]}"
exit 0

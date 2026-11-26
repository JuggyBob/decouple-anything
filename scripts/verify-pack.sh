#!/usr/bin/env bash
# Fail-closed publishability gate. Private ignored files are intentionally
# absent from Git, so the exact --allow-dirty package forms are required.
set -euo pipefail
export LC_ALL=C
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR='A:\ToolCache\target\decouple-anything'
export TSLP_OFFLINE=1
export TSLP_LANGUAGES=javascript,typescript,tsx,python
export TSLP_LINK_MODE=static

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { printf 'verify-pack: ERROR: %s\n' "$*" >&2; exit 1; }

[[ -d "$CARGO_TARGET_DIR" ]] || fail "retained target directory missing: $CARGO_TARGET_DIR"

repo_root="$(pwd)"
if command -v cygpath >/dev/null 2>&1; then
  export PROJECT_ROOT="$(cygpath -m "$repo_root/src/core/tree-sitter")"
else
  export PROJECT_ROOT="$repo_root/src/core/tree-sitter"
fi

# DECISION-048: one exact locked fetch primes the registry cache so the locked
# package checks below do not attempt HTTP while CARGO_NET_OFFLINE is in effect.
if ! cargo fetch --locked; then
  fail 'cargo fetch --locked failed; cannot verify package without a locked cache'
fi

# Exact file set: no private/internal path may be present in the package list.
manifest="$(CARGO_NET_OFFLINE=true cargo package --locked --allow-dirty --list)"
if printf '%s\n' "$manifest" | grep -Eq '(^|/)(orchestration|handoff|reports|requests|\.opencode|\.decouple|contracts/holdouts|docs/adr|docs/contracts)(/|$)'; then
  fail 'private/internal path present in cargo package --list'
fi
if printf '%s\n' "$manifest" | grep -Eq '(\.env|\.pem|\.key|\.p12|\.pfx|credentials.*\.json)'; then
  fail 'secret-named file present in cargo package --list'
fi
[[ -n "$manifest" ]] || fail 'cargo package --list produced no files'

# Real package build and dry-run publish; no retries, no ignored failures.
# DECISION-049: clear CARGO_NET_OFFLINE ONLY for the tarball package build so
# registry verification can proceed after the locked fetch; every other gate
# (manifest list, dry-run publish) stays offline. Fail closed on package error.
if ! env -u CARGO_NET_OFFLINE cargo package --locked --allow-dirty; then
  fail 'cargo package --locked --allow-dirty failed'
fi
env -u CARGO_NET_OFFLINE cargo publish --dry-run --locked --allow-dirty

printf 'verify-pack: package list, package build, and dry-run publish passed\n'
exit 0

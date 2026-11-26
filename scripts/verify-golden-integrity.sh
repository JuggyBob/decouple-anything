#!/usr/bin/env bash
# Fail-closed golden-seal integrity gate. Never reads holdout contents, never
# re-records; verifies the authoritative manifest and its published copy.
set -euo pipefail
export LC_ALL=C

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { printf 'verify-golden-integrity: ERROR: %s\n' "$*" >&2; exit 1; }

authority='contracts/golden-manifest.sha256'
published='tests/_golden-manifest.sha256'
[[ -f "$authority" ]] || fail "missing authoritative golden manifest: $authority"
[[ -f "$published" ]] || fail "missing published golden manifest copy: $published"

# Published copy must be byte-identical to the frozen authority.
cmp -s "$authority" "$published" || fail 'published golden manifest is not byte-identical to authority'

# Every manifest line is a well-formed sha256 record; each referenced path is
# present and matches its recorded hash. Holdout contents are never printed.
records=0
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  if ! printf '%s\n' "$line" | grep -Eq '^[0-9a-f]{64}  [^ ].+$'; then
    fail "malformed golden manifest record: $line"
  fi
  expected=${line%%  *}
  path=${line#*  }
  path=${path%$'\r'}
  [[ -f "$path" ]] || fail "golden manifest references missing file: $path"
  actual=$(sha256sum "$path" | awk '{print $1}')
  [[ "$actual" == "$expected" ]] || fail "hash mismatch for golden record: $path"
  records=$((records + 1))
done < "$authority"

[[ "$records" -eq 36 ]] || fail "expected 36 golden records (12 holdouts x 3), found $records"

# No snapshot was re-recorded or left as a pending .snap.new.
if git diff --exit-code -- '*.snap' '*.snap.new' >/dev/null 2>&1; then
  :
else
  fail 'golden snapshots differ from committed state'
fi
if find . -name '*.snap.new' -print -quit | grep -q .; then
  fail 'pending .snap.new file present'
fi

printf 'verify-golden-integrity: %d golden records verified; published copy matches\n' "$records"
exit 0

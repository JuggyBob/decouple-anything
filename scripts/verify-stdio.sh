#!/usr/bin/env bash
# Fail-closed stdio MCP stdout-purity gate. Runs the locally built binary only
# (never cargo-mutants, never clean). Uses the retained target directory.
set -euo pipefail
export LC_ALL=C
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR='A:\ToolCache\target\decouple-anything'
export TSLP_OFFLINE=1
export TSLP_LANGUAGES=javascript,typescript,tsx,python
export TSLP_LINK_MODE=static

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { printf 'verify-stdio: ERROR: %s\n' "$*" >&2; exit 1; }

[[ -d "$CARGO_TARGET_DIR" ]] || fail "retained target directory missing: $CARGO_TARGET_DIR"

bin=""
for candidate in "$CARGO_TARGET_DIR/debug/decouple-anything.exe" \
                 "$CARGO_TARGET_DIR/debug/decouple-anything" \
                 "$CARGO_TARGET_DIR/release/decouple-anything.exe" \
                 "$CARGO_TARGET_DIR/release/decouple-anything"; do
  if [[ -f "$candidate" ]]; then bin="$candidate"; break; fi
done
[[ -n "$bin" ]] || fail 'no built decouple-anything binary in retained target directory'

# Build the binary here if absent was already rejected above; no retries.
# Feed a legacy initialize request and capture stdout separately from stderr.
request='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"verify-stdio","version":"1.0.0"}}}'
out="$(mktemp)"
err="$(mktemp)"
trap 'rm -f "$out" "$err"' EXIT
if ! printf '%s\n' "$request" | "$bin" mcp >"$out" 2>"$err"; then
  fail "binary exited non-zero on initialize probe"
fi

# No BOM, no ANSI escapes, no batch arrays.
if LC_ALL=C grep -q $'\x1b' "$out"; then fail 'ANSI escape in stdout'; fi
if head -c 3 "$out" | od -An -tx1 | grep -q 'ef bb bf'; then fail 'BOM in stdout'; fi
if grep -Eq '^\[' "$out"; then fail 'JSON-RPC batch array in stdout'; fi

lines=0
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  lines=$((lines + 1))
  if ! printf '%s' "$line" | grep -Eq '^\{"jsonrpc":"2\.0",.*\}$'; then
    fail "stdout line is not compact NDJSON JSON-RPC: $line"
  fi
  if ! printf '%s' "$line" | grep -Eq '"(method|result|error)"'; then
    fail 'stdout line lacks one of method/result/error'
  fi
done < "$out"
[[ "$lines" -ge 1 ]] || fail 'no JSON-RPC response on stdout'

printf 'verify-stdio: %d stdout line(s) are compact NDJSON JSON-RPC\n' "$lines"
exit 0

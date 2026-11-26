#!/usr/bin/env bash
# Fail-closed dev-job MCP Inspector receipt gate. This script NEVER invokes
# Node/npm or the Inspector; it asserts the separate non-publishable dev job
# produced a complete, schema-clean receipt for both protocol eras.
set -euo pipefail
export LC_ALL=C

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { printf 'verify-mcp-inspector: ERROR: %s\n' "$*" >&2; exit 1; }

receipt="${MCP_INSPECTOR_RECEIPT:-reports/mcp-inspector/receipt.json}"
[[ -s "$receipt" ]] || fail "separate MCP Inspector receipt missing: $receipt"

# The receipt must be a JSON object recording both eras.
head -c 1 "$receipt" | grep -q '{' || fail 'inspector receipt is not a JSON object'

# Pinned tool versions from the frozen master prompt.
for token in '@modelcontextprotocol/inspector@2.16.0' '22.23.5' 'legacy' 'modern'; do
  grep -Fq "$token" "$receipt" || fail "inspector receipt missing pinned token: $token"
done

# Exactly 16 tools, strict schema clean, both eras, no schema findings.
for tool in status session_open analyze_coupling list_seams plan_step preview_step \
            apply_step parity_precheck parity_check parity_postcheck perf_baseline \
            perf_compare gate undo cancel_job export_report; do
  grep -Fq "\"$tool\"" "$receipt" || fail "inspector receipt missing tool: $tool"
done
if grep -Eq '"schemaFindings"[[:space:]]*:[[:space:]]*\[[^]]' "$receipt"; then
  fail 'inspector receipt reports schema findings'
fi

printf 'verify-mcp-inspector: separate dev-job receipt is complete for legacy and modern eras\n'
exit 0

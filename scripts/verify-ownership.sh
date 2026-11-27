#!/usr/bin/env bash
# Fail-closed G0 ownership and permission audit. No network or product execution.
set -euo pipefail
export LC_ALL=C
shopt -s globstar nullglob dotglob

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

errors=0
fail() { printf 'ownership: ERROR: %s\n' "$*"; errors=$((errors + 1)); }

expected_roles=$(cat <<'EOF'
architect
harness-config
scaffold
permissions-auditor
security
fixtures
coupling-analyzer
seam-planner
transformer
parity-engine
perf-gate
gate-engine
model-core
config-core
cli
mcp-server
unit-tests-core
unit-tests-parity
unit-tests-perf
unit-tests-adapters
unit-tests-surfaces
unit-tests-security
contract-tests
golden-tester
e2e-verifier
adversarial-tester
mutation-verifier
golden-docs-ci
sync
final-reviewer
EOF
)

# Base section 2 rules followed by the ordered DECISION-011 omission grants.
expected_rules=$(cat <<'EOF'
architect|allow|contracts/**
architect|deny|contracts/seams.json
architect|deny|contracts/security-manifest.sha256
architect|allow|docs/adr/**
architect|allow|docs/contracts/**
architect|allow|src/contracts/**
architect|allow|src/mcp/contracts.rs
architect|allow|handoff/w0/architect.done.md
architect|allow|handoff/receipts/w0/architect.json
architect|allow|reports/architect/w0/**
architect|allow|CONTRACTS.md
architect|allow|OWNERS.md
architect|allow|contracts/security-manifest.sha256
architect|allow|handoff/w3/architect.done.md
architect|allow|handoff/receipts/w3/architect.json
architect|allow|reports/architect/w3/**
harness-config|allow|.opencode/agents/**
harness-config|allow|.opencode/agents/harness-config.md
harness-config|allow|opencode.jsonc
scaffold|allow|Cargo.toml
scaffold|allow|Cargo.lock
scaffold|allow|rust-toolchain.toml
scaffold|allow|clippy.toml
scaffold|allow|deny.toml
scaffold|allow|.cargo/config.toml
scaffold|allow|.config/nextest.toml
scaffold|allow|.gitignore
scaffold|allow|src/lib.rs
scaffold|allow|src/core/**
scaffold|allow|src/bin/**
scaffold|deny|src/bin/decouple-anything.rs
scaffold|deny|src/bin/stdio.rs
scaffold|allow|scripts/build.sh
scaffold|allow|scripts/verify-all.sh
scaffold|allow|docs/demo.gif
scaffold|allow|reports/scaffold/w5/**
permissions-auditor|allow|reports/permissions/**
security|allow|src/security/**
security|allow|SECURITY.md
security|allow|docs/THREAT_MODEL.md
security|allow|security/tool-manifest.sha256
security|allow|security/gitleaks.toml
security|allow|.github/workflows/security.yml
security|allow|scripts/sbom.sh
fixtures|allow|tests/fixtures/**
coupling-analyzer|allow|src/coupling/**
coupling-analyzer|allow|src/analyze/languages/**
seam-planner|allow|src/seams/**
seam-planner|allow|contracts/seams.json
transformer|allow|src/transform/**
transformer|allow|src/plan/**
transformer|allow|src/apply/**
parity-engine|allow|src/parity/**
perf-gate|allow|src/perf/**
gate-engine|allow|src/gate/**
model-core|allow|src/model/**
config-core|allow|src/config/**
config-core|allow|src/error/**
config-core|allow|src/util/**
cli|allow|src/cli/**
cli|allow|src/bin/decouple-anything.rs
mcp-server|allow|src/mcp/**
mcp-server|deny|src/mcp/contracts.rs
mcp-server|allow|src/state/**
mcp-server|allow|src/bin/stdio.rs
unit-tests-core|allow|tests/unit/core/**
unit-tests-core|deny|src/**
unit-tests-parity|allow|tests/unit/parity/**
unit-tests-parity|deny|src/**
unit-tests-perf|allow|tests/unit/perf/**
unit-tests-perf|deny|src/**
unit-tests-adapters|allow|tests/unit/adapters/**
unit-tests-adapters|deny|src/**
unit-tests-surfaces|allow|tests/unit/surfaces/**
unit-tests-surfaces|allow|tests/unit/cli/**
unit-tests-surfaces|allow|tests/unit/mcp/**
unit-tests-surfaces|deny|src/**
unit-tests-security|allow|tests/unit/security/**
unit-tests-security|deny|src/**
contract-tests|allow|tests/contract/**
contract-tests|allow|tests/mcp-contract/**
contract-tests|deny|src/**
golden-tester|allow|tests/golden/**
golden-tester|allow|tests/_golden-manifest.sha256
golden-tester|deny|src/**
golden-tester|deny|contracts/holdouts/**
e2e-verifier|allow|tests/e2e/**
e2e-verifier|allow|tests/cli-e2e/**
e2e-verifier|deny|src/**
e2e-verifier|deny|contracts/holdouts/**
adversarial-tester|allow|tests/adversarial/**
adversarial-tester|deny|src/**
adversarial-tester|deny|contracts/holdouts/**
mutation-verifier|allow|tests/_mutation-verification/**
mutation-verifier|deny|src/**
mutation-verifier|deny|contracts/holdouts/**
golden-docs-ci|allow|docs/**
golden-docs-ci|deny|docs/demo.gif
golden-docs-ci|deny|docs/adr/**
golden-docs-ci|deny|docs/contracts/**
golden-docs-ci|deny|docs/THREAT_MODEL.md
golden-docs-ci|allow|README.md
golden-docs-ci|allow|CHANGELOG.md
golden-docs-ci|allow|CONTRIBUTING.md
golden-docs-ci|allow|CODE_OF_CONDUCT.md
golden-docs-ci|allow|.github/**
golden-docs-ci|deny|.github/workflows/security.yml
golden-docs-ci|allow|.github/workflows/security.yml
golden-docs-ci|allow|scripts/**
golden-docs-ci|deny|scripts/build.sh
golden-docs-ci|deny|scripts/sbom.sh
golden-docs-ci|deny|scripts/docs-validate.sh
golden-docs-ci|deny|scripts/verify-pack.sh
golden-docs-ci|deny|scripts/verify-all.sh
golden-docs-ci|deny|scripts/verify-release-boundary.sh
golden-docs-ci|deny|contracts/holdouts/**
golden-docs-ci|allow|reports/mcp-inspector/receipt.json
sync|allow|A:/Projects/Active/decouple-anything/Release/**
sync|deny|A:/Projects/Active/decouple-anything/Internal/**
final-reviewer|allow|tests/_audit-report.md
final-reviewer|deny|src/**
final-reviewer|deny|contracts/holdouts/**
golden-docs-ci|allow|scripts/docs-validate.sh
golden-docs-ci|allow|scripts/verify-pack.sh
e2e-verifier|allow|scripts/verify-release-boundary.sh
EOF
)

for required in OWNERS.md opencode.jsonc .opencode/agents; do
  [[ -e "$required" ]] || fail "missing authority input: $required"
done
if [[ ! -f OWNERS.md || ! -f opencode.jsonc || ! -d .opencode/agents ]]; then
  printf 'ownership: BLOCKED (authority inputs missing)\n'
  exit 1
fi

profile_entries=(.opencode/agents/*)
all_entries=${#profile_entries[@]}
[[ "$all_entries" -eq 30 ]] || fail "expected exactly 30 profile entries, found $all_entries"
actual_roles=$(for entry in "${profile_entries[@]}"; do
  [[ -f "$entry" ]] || continue
  base=$(basename "$entry")
  [[ "$base" == *.md ]] || continue
  printf '%s\n' "${base%.md}"
done | sort)
expected_roles_sorted=$(printf '%s\n' "$expected_roles" | sort)
if [[ "$actual_roles" != "$expected_roles_sorted" ]]; then
  fail "profile roster differs from the authoritative 30 lowercase roles"
  printf 'ownership: expected roster:\n%s\n' "$expected_roles_sorted"
  printf 'ownership: actual roster:\n%s\n' "$actual_roles"
fi
while IFS= read -r role; do
  [[ "$role" == "$(printf '%s' "$role" | tr '[:upper:]' '[:lower:]')" ]] || fail "non-lowercase role file: $role"
done <<< "$actual_roles"
[[ ! -e .opencode/agents/pipeline-core.md ]] || fail "pipeline-core profile exists"
if grep -q '^### pipeline-core$' OWNERS.md; then fail "pipeline-core ownership row exists"; fi

owner_headings=$(awk '
  /^## 2\./ {inside=1; next}
  /^## 3\./ {inside=0}
  inside && /^### / {line=$0; sub(/\r$/, "", line); sub(/^### /, "", line); print line}
' OWNERS.md)
if [[ "$owner_headings" != "$expected_roles" ]]; then
  fail "OWNERS.md section 2 role headings/order differ"
  printf 'ownership: expected headings:\n%s\n' "$expected_roles"
  printf 'ownership: actual headings:\n%s\n' "$owner_headings"
fi

actual_rules=$(awk '
  /^## 2\./ {inside=1; next}
  /^## 3\./ {inside=0; next}
  /^## 6\./ {inside=1; next}
  /^## 7\./ {inside=0; next}
  inside && /^### / {role=substr($0,5); next}
  inside && /^[0-9]+\. (allow|deny) `/ {
    line=$0
    sub(/\r$/, "", line)
    sub(/^[0-9]+\. /, "", line)
    split(line, parts, " ")
    resource=parts[2]
    gsub(/^`|`$/, "", resource)
    gsub(/\\/, "/", resource)
    print role "|" parts[1] "|" resource
  }
' OWNERS.md)
if [[ "$actual_rules" != "$expected_rules" ]]; then
  fail "OWNERS.md ordered base and DECISION-011 omission rules differ"
  printf 'ownership: expected rules:\n%s\n' "$expected_rules"
  printf 'ownership: actual rules:\n%s\n' "$actual_rules"
fi

grep -Fq 'For G0 only, architect may create and freeze `CONTRACTS.md`, `OWNERS.md` and `contracts/security-manifest.sha256`.' OWNERS.md || fail "DECISION-001 bootstrap authority text missing"
grep -Fq 'There is no `pipeline-core` role, profile or ownership row.' OWNERS.md || fail "DECISION-002 alias prohibition missing"
grep -Fq '## 6. DECISION-011 omission authority' OWNERS.md || fail "DECISION-011 omission authority section missing"
grep -Fq '1. allow `scripts/docs-validate.sh`' OWNERS.md || fail "DECISION-011 docs-validate grant missing"
grep -Fq '2. allow `scripts/verify-pack.sh`' OWNERS.md || fail "DECISION-011 verify-pack grant missing"
grep -Fq '1. allow `scripts/verify-release-boundary.sh`' OWNERS.md || fail "DECISION-011 release-boundary grant missing"
grep -Fq 'Default deny read on `contracts/holdouts/**` for every role and sub-agent.' OWNERS.md || fail "holdout default-deny authority missing"
grep -Fq 'Deny `src/**` writes for all unit-test, contract, golden, e2e, adversarial, mutation, final-reviewer and permissions-auditor roles.' OWNERS.md || fail "test/reviewer source-deny authority missing"
grep -Fq '## 5. DECISION-002 pipeline alias' OWNERS.md || fail "DECISION-002 alias authority missing"
if [[ -f orchestration/DECISION-020.md ]] && grep -Fq 'opencode-go/hy4-flash-free#high' orchestration/DECISION-020.md; then
  printf 'ownership: DECISION-020 model override acknowledged\n'
else
  fail "DECISION-020 new model authority missing"
fi

normalize_resource() { printf '%s' "$1" | sed 's#\\#/#g'; }
profile_permissions() {
  awk '
    function die(message) { print "PARSE_ERROR: " message; failed=1; exit 1 }
    function trim(value) { sub(/^ +/, "", value); sub(/ +$/, "", value); return value }
    function json_field(line, key, marker, start, i, character, escape, output) {
      marker = key ":"
      start = index(line, marker)
      if (start == 0) return ""
      start += length(marker)
      while (substr(line, start, 1) == " ") start++
      if (substr(line, start, 1) == "\"") {
        start++
        output = ""
        for (i = start; i <= length(line); i++) {
          character = substr(line, i, 1)
          if (character == "\"") return output
          if (character != "\\") { output = output character; continue }
          i++
          escape = substr(line, i, 1)
          if (escape == "\"" || escape == "\\" || escape == "/") output = output escape
          else if (escape == "b") output = output sprintf("%c", 8)
          else if (escape == "f") output = output sprintf("%c", 12)
          else if (escape == "n") output = output "\n"
          else if (escape == "r") output = output "\r"
          else if (escape == "t") output = output "\t"
          else die("unsupported permission string escape")
        }
        die("unterminated permission string")
      }
      output = ""
      for (i = start; i <= length(line); i++) {
        character = substr(line, i, 1)
        if (character == "," || character == "}") break
        output = output character
      }
      return trim(output)
    }
    NR == 1 { line=$0; sub(/\r$/, "", line); if (line != "---") die("profile frontmatter must start on line 1"); front=1; next }
    front { line=$0; sub(/\r$/, "", line); if (line == "---") {closed=1; exit} }
    !front { next }
    {
      action = json_field($0, "action")
      resource = json_field($0, "resource")
      effect = json_field($0, "effect")
      if (action ~ /[\t\r\n]/ || resource ~ /[\t\r\n]/ || effect ~ /[\t\r\n]/) die("control character in permission field")
      if (action != "" && resource != "" && (effect == "allow" || effect == "deny")) print action "\t" resource "\t" effect
    }
    END { if (failed) exit 1; if (!closed) die("profile frontmatter closing delimiter missing") }
  ' "$1"
}
profile_rules() {
  profile_permissions "$1" | awk -F '\t' '$1 == "edit" {print $3 "|" $2}' | while IFS='|' read -r effect resource; do
    printf '%s|%s\n' "$effect" "$(normalize_resource "$resource")"
  done
}

target_prefix='$env:CARGO_TARGET_DIR='"'"'A:\ToolCache\target\decouple-anything'"'"'; '
offline_prefix="${target_prefix}"'$env:TSLP_OFFLINE='"'"'1'"'"'; $env:TSLP_LANGUAGES='"'"'javascript,typescript,tsx,python'"'"'; $env:TSLP_LINK_MODE='"'"'static'"'"'; $env:PROJECT_ROOT='"'"'A:\Projects\Active\decouple-anything\Internal\src\core\tree-sitter'"'"'; $env:CARGO_NET_OFFLINE='"'"'true'"'"'; '
git_bash_prefix="& 'C:\\Program Files\\Git\\bin\\bash.exe' scripts/"

perm_has() {
  WANTED_ACTION=$1 WANTED_RESOURCE=$2 WANTED_EFFECT=$3 awk -F '\t' '
    BEGIN {wanted_action=ENVIRON["WANTED_ACTION"]; wanted_resource=ENVIRON["WANTED_RESOURCE"]; wanted_effect=ENVIRON["WANTED_EFFECT"]}
    $1 == wanted_action && $2 == wanted_resource && $3 == wanted_effect {found=1}
    END {exit found ? 0 : 1}
  ' <<< "$perms"
}
perm_action_count() {
  awk -F '\t' -v wanted_action="$1" '$1 == wanted_action {n++} END {print n+0}' <<< "$perms"
}
perm_exact_count() {
  WANTED_ACTION=$1 WANTED_RESOURCE=$2 WANTED_EFFECT=$3 awk -F '\t' '
    BEGIN {wanted_action=ENVIRON["WANTED_ACTION"]; wanted_resource=ENVIRON["WANTED_RESOURCE"]; wanted_effect=ENVIRON["WANTED_EFFECT"]}
    $1 == wanted_action && $2 == wanted_resource && $3 == wanted_effect {n++}
    END {print n+0}
  ' <<< "$perms"
}
perm_any_allow() {
  awk -F '\t' -v wanted_action="$1" '$1 == wanted_action && $3 == "allow" {found=1} END {exit found ? 0 : 1}' <<< "$perms"
}

declare -A role_rules=()
while IFS= read -r role; do
  profile=".opencode/agents/$role.md"
  [[ -f "$profile" ]] || { fail "$role profile missing"; continue; }
  model_count=$(awk 'NR==1{line=$0; sub(/\r$/, "", line); if(line!="---") exit 2; f=1; next} f{line=$0; sub(/\r$/, "", line); if(line=="---") exit; if(line ~ /^model:/) n++} END{print n+0}' "$profile")
  mode_count=$(awk 'NR==1{line=$0; sub(/\r$/, "", line); if(line!="---") exit 2; f=1; next} f{line=$0; sub(/\r$/, "", line); if(line=="---") exit; if(line ~ /^mode:/) n++} END{print n+0}' "$profile")
  [[ "$model_count" -eq 1 ]] || fail "$role must declare model exactly once"
  [[ "$mode_count" -eq 1 ]] || fail "$role must declare mode exactly once"
  model_value=$(awk 'NR==1{f=1; next} f{line=$0; sub(/\r$/, "", line); if(line=="---") exit; if(line ~ /^model:/){sub(/^model:[[:space:]]*/, "", line); print line; exit}}' "$profile")
  mode_value=$(awk 'NR==1{f=1; next} f{line=$0; sub(/\r$/, "", line); if(line=="---") exit; if(line ~ /^mode:/){sub(/^mode:[[:space:]]*/, "", line); print line; exit}}' "$profile")
  [[ "$model_value" == opencode-go/hy4-flash-free#high ]] || fail "$role model pin mismatch (DECISION-020)"
  [[ "$mode_value" == subagent ]] || fail "$role mode must be subagent"
  if ! perms=$(profile_permissions "$profile"); then
    fail "$role has malformed permission frontmatter"
    printf '%s\n' "$perms"
    continue
  fi
  first_perm=$(head -n 1 <<< "$perms")
  [[ "$first_perm" == $'*\t*\tdeny' ]] || fail "$role must begin with deny-all permissions"
  [[ "$(perm_action_count subagent)" -eq 1 ]] || fail "$role must have exactly one subagent rule"
  perm_has subagent '*' deny || fail "$role does not deny subagents"
  if perm_any_allow subagent; then fail "$role allows subagents"; fi
  perm_has execute '*' deny || fail "$role does not deny execute"

  if [[ "$role" == architect ]]; then
    perm_has read '*' allow || fail "architect W0 holdout-authoring read exception missing"
    if perm_has read 'contracts/holdouts/**' deny; then fail "architect W0 holdout-authoring exception is denied"; fi
  else
    perm_has read 'contracts/holdouts/**' deny || fail "$role holdout read denial missing"
  fi
  perm_has external_directory 'A:/Projects/Active/repro-anything/*' deny || fail "$role repro denial missing"
  if [[ "$role" == sync ]]; then
    release_seq=$(awk -F '\t' '$1 == "external_directory" && index($2, "A:/Projects/Active/decouple-anything/Release/") == 1 {print $2 "\t" $3}' <<< "$perms")
    [[ "$release_seq" == $'A:/Projects/Active/decouple-anything/Release/*\tdeny\nA:/Projects/Active/decouple-anything/Release/*\tallow' ]] || fail "sync Release ordered deny/allow mismatch"
  else
    perm_has external_directory 'A:/Projects/Active/decouple-anything/Release/*' deny || fail "$role Release denial missing"
    if awk -F '\t' '$1 == "external_directory" && index($2, "A:/Projects/Active/decouple-anything/Release/") == 1 && $3 == "allow" {found=1} END {exit found ? 0 : 1}' <<< "$perms"; then fail "$role allows Release"; fi
  fi

  [[ "$(perm_action_count websearch)" -eq 1 ]] || fail "$role must deny websearch and have no query-pattern allows"
  perm_has websearch '*' deny || fail "$role websearch denial missing"
  perm_has grep '*' deny || fail "$role grep denial missing"
  if awk -F '\t' '$1 == "shell" && ($2 == "bash -c" || $2 == "pwsh -File" || $2 == "bash *") {found=1} END {exit found ? 0 : 1}' <<< "$perms"; then fail "$role allows arbitrary shell/script execution"; fi

  script_runner=0
  while IFS=$'\t' read -r action resource effect; do
    [[ "$effect" == allow && "$action" == shell ]] || continue
    case "$resource" in
      *scripts/*.sh)
        script_runner=1
        # DECISION-039: a scripts/*.sh token inside a git command is a pathspec
        # argument, not an invocation. The Git Bash form requirement applies
        # only to actual bash/sh/absolute-Git-Bash invocations of a script.
        git_pathspec=0
        case "$resource" in
          git\ *|git|*'; git '*|*';git '*) git_pathspec=1 ;;
        esac
        if [[ "$git_pathspec" -eq 0 ]]; then
          case "$resource" in
            "$git_bash_prefix"*.sh) ;;
            *) fail "$role script invocation is not the DECISION-013 Git Bash form: $resource" ;;
          esac
        fi
        ;;
    esac
    if [[ "$resource" == 'cargo clean' || "$resource" == 'cargo clean '* ]]; then
      fail "$role allows cargo clean; DECISION-020 cancels all cleanup allowances"
    fi
    case "$resource" in
      *'cargo build '*|*'cargo check '*|*'cargo fmt '*|*'cargo clippy '*|*'cargo test '*|*'cargo nextest '*|*'cargo llvm-cov '*)
        [[ "$resource" == "$offline_prefix"cargo* ]] || fail "$role Cargo allowance lacks exact DECISION-007/020 offline prefix: $resource"
        ;;
    esac
  done <<< "$perms"
  if [[ "$(perm_action_count shell)" -gt 0 ]]; then
    if awk -F '\t' '$1 == "shell" && ($2 ~ /(^|[ ;])cargo clean([ ;]|$)/ || $2 ~ /(^|[ ;])(rm|rmdir|del|erase|Remove-Item|clear|purge)([ ;]|$)/) {found=1} END {exit found ? 0 : 1}' <<< "$perms"; then
      fail "$role allows a clean or deletion command path"
    fi
  fi
  if [[ "$script_runner" -eq 1 ]]; then
    perm_has external_directory 'C:/Program Files/Git/*' allow || fail "$role script runner lacks exact Git toolchain boundary"
  else
    if perm_has external_directory 'C:/Program Files/Git/*' allow; then fail "$role is not a script runner but allows Git toolchain boundary"; fi
  fi

  for wave in w0 w1a w1b w2a w2b w2c w3 w4 w5; do
    perm_has shell "& 'reports/$role/$wave/collect-evidence.ps1'" allow || fail "$role missing lowercase collect-evidence allowance for $wave"
    perm_has shell "& 'reports/$role/$wave/verify-handoff.ps1'" allow || fail "$role missing lowercase verify-handoff allowance for $wave"
    perm_has shell "& 'reports/$role/$wave/run-verification.ps1'" allow || fail "$role missing lowercase DECISION-014 runner allowance for $wave"
  done
  if grep -Eq "reports/$role/W[0-9]" "$profile"; then fail "$role retains uppercase DECISION-009 evidence path"; fi

  rules=$(profile_rules "$profile")
  role_rules["$role"]=$'deny|*\n'"$rules"
  expected_profile_rules=$'deny|*\n'"$(printf '%s\n' "$expected_rules" | grep "^$role|" | sed "s/^$role|//")"
  if [[ "$role" != architect ]]; then
    if [[ "$role" == permissions-auditor ]]; then
      expected_profile_rules+=$'\n''deny|src/**'
    fi
    if [[ "$role" == harness-config ]]; then
      expected_profile_rules+=$'\n'"allow|handoff/w0/harness-config.done.md"$'\n'"allow|handoff/receipts/w0/harness-config.json"$'\n'"allow|reports/harness-config/w0/**"
    else
      expected_profile_rules+=$'\n'"allow|handoff/*/$role.done.md"$'\n'"allow|handoff/receipts/*/$role.json"$'\n'"allow|reports/$role/**"
    fi
  fi
  if [[ "$rules" != "$expected_profile_rules" ]]; then
    fail "$role ordered edit grants/exclusions differ from OWNERS.md"
  fi
done <<< "$expected_roles"

for role in unit-tests-core unit-tests-parity unit-tests-perf unit-tests-adapters unit-tests-surfaces unit-tests-security contract-tests golden-tester e2e-verifier adversarial-tester mutation-verifier final-reviewer permissions-auditor; do
  [[ "${role_rules[$role]:-}" == *$'\ndeny|src/**'* ]] || fail "$role lacks final src/** edit denial"
done
for role in architect harness-config scaffold security coupling-analyzer seam-planner transformer parity-engine perf-gate gate-engine model-core config-core cli mcp-server golden-docs-ci; do
  if printf '%s\n' "${role_rules[$role]:-}" | grep -Eq '^allow\|tests/.*\.rs$'; then fail "$role implementer owns a Rust test file"; fi
done

effective_allowed() {
  local role=$1 path=$2 action pattern allowed=deny
  while IFS='|' read -r action pattern; do
    [[ -n "$pattern" ]] || continue
    if [[ "$path" == $pattern ]]; then allowed=$action; fi
  done <<< "${role_rules[$role]:-}"
  [[ "$allowed" == allow ]]
}
declare -A probe_owners=()
while IFS='|' read -r role action pattern; do
  [[ "$action" == allow ]] || continue
  probe=${pattern//\*\*/__ownership_probe__/file.rs}
  probe=${probe//\*/__ownership_probe__}
  for candidate in $expected_roles; do
    if effective_allowed "$candidate" "$probe"; then
      key="$probe"
      probe_owners["$key"]="${probe_owners[$key]:-} $role"
    fi
  done
done <<< "$expected_rules"
for probe in "${!probe_owners[@]}"; do
  owners=${probe_owners[$probe]}
  count=$(wc -w <<< "$owners")
  [[ "$count" -le 1 ]] || fail "overlapping implementation/test grant for $probe:$owners"
done

provider_rules=$(sed -n 's/.*"action": "provider.use", "resource": "\([^"]*\)", "effect": "\([^"]*\)".*/\2|\1/p' opencode.jsonc)
[[ "$provider_rules" == $'deny|*\nallow|opencode-go' ]] || fail "provider.use must deny all then allow only opencode-go"
top_model_count=$(awk '/^  "model":/ {n++} END {print n+0}' opencode.jsonc)
[[ "$top_model_count" -eq 1 ]] || fail "top-level model must be declared exactly once"
grep -Fq '"model": "opencode-go/hy4-flash-free#high"' opencode.jsonc || fail "top-level model pin missing (DECISION-020)"
grep -Fq '"subagent_depth": 1' opencode.jsonc || fail "subagent depth must be 1"

top_perms=$(awk '
  /^  "permissions"/ {inside=1; next}
  inside && /^  "policies"/ {inside=0}
  inside && /"action"/ {print}
' opencode.jsonc)
root_shell_count=$(printf '%s\n' "$top_perms" | awk '$0 ~ /"action": "shell"/ {n++} END {print n+0}')
[[ "$root_shell_count" -eq 1 ]] || fail "DECISION-013 root permissions must contain only shell deny"
printf '%s\n' "$top_perms" | grep -Fq '{ "action": "shell", "resource": "*", "effect": "deny" }' || fail "root shell deny missing"
external_count=$(printf '%s\n' "$top_perms" | awk '$0 ~ /"action": "external_directory"/ {n++} END {print n+0}')
[[ "$external_count" -eq 2 ]] || fail "top-level external_directory must contain only the DECISION-007 ordered denies"
printf '%s\n' "$top_perms" | grep -Fq '{ "action": "external_directory", "resource": "*", "effect": "deny" }' || fail "top-level external deny missing"
printf '%s\n' "$top_perms" | grep -Fq '{ "action": "external_directory", "resource": "A:/Projects/Active/decouple-anything/Release/*", "effect": "deny" }' || fail "top-level ordered Release deny missing"
if grep -Fq '"tool.use", "resource": "external_directory:A:/Projects/Active/decouple-anything/Release/*"' opencode.jsonc; then fail "global Release hard-deny still blocks authorized sync"; fi
grep -Fq '"tool.use", "resource": "external_directory:A:/Projects/Active/repro-anything/*", "effect": "deny"' opencode.jsonc || fail "global repro hard-deny missing"
websearch_count=$(printf '%s\n' "$top_perms" | awk '$0 ~ /"action": "websearch"/ {n++} END {print n+0}')
[[ "$websearch_count" -eq 1 ]] || fail "DECISION-007 requires only a top-level websearch deny"
printf '%s\n' "$top_perms" | grep -Fq '{ "action": "websearch", "resource": "*", "effect": "deny" }' || fail "top-level websearch deny missing"
if grep -Fq '"tool.use", "resource": "shell:cargo clean' opencode.jsonc; then fail "DECISION-020 global cargo clean hard-deny remains"; fi
if grep -Fq 'opencode-go/hungerg-free' opencode.jsonc; then fail "stale DECISION-020 superseded model pin remains in root configuration"; fi

for role in golden-docs-ci scaffold; do
  profile=".opencode/agents/$role.md"
  if ! perms=$(profile_permissions "$profile"); then
    fail "$role has malformed permission frontmatter during package check"
    continue
  fi
  perm_has shell "${target_prefix}cargo package --locked --allow-dirty --list" allow || fail "$role lacks exact target-prefixed package-list allowance"
  perm_has shell "${target_prefix}cargo package --locked --allow-dirty" allow || fail "$role lacks exact target-prefixed package allowance"
done

# DECISION-013 staged trust: only the three G0 scripts are required now.
g0_scripts=(scripts/verify-ownership.sh scripts/verify-internal-hygiene.sh scripts/check-handoffs.sh)
for script in "${g0_scripts[@]}"; do
  [[ -f "$script" ]] || fail "missing G0 bootstrap script: $script"
done
for script in scripts/*.sh; do
  [[ -f "$script" ]] || continue
  owners=""
  for role in $expected_roles; do
    if effective_allowed "$role" "$script"; then owners="$owners $role"; fi
  done
  owner_count=$(wc -w <<< "$owners")
  [[ "$owner_count" -eq 1 ]] || fail "existing script must have exactly one write owner: $script ($owners)"
  script_hash=$(sha256sum "$script" | awk '{print $1}')
  printf 'SCRIPT_TRUST\t%s\t%s\t%s\n' "$script" "${owners# }" "$script_hash"
done

golden_profile=.opencode/agents/golden-docs-ci.md
current_perms=$perms
perms=$(profile_permissions "$golden_profile")
perm_has shell "& 'reports/golden-docs-ci/w0/run-verification.ps1'" allow || fail "golden-docs-ci lacks exact DECISION-014 W0 verification runner"
perms=$current_perms

if [[ "$errors" -ne 0 ]]; then
  printf 'ownership: BLOCKED (%d violations)\n' "$errors"
  exit 1
fi
printf 'ownership: 30 roles, ordered grants, exclusions, denials, staged script trust, and provider pin are consistent\n'

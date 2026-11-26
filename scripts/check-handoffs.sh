#!/usr/bin/env bash
# Fail-closed handoff validator. Strict YAML-frontmatter and JSON-receipt parsers
# use POSIX awk only; no YAML/JSON library, Node, Python, jq, or network.
set -euo pipefail
export LC_ALL=C
shopt -s nullglob

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

errors=0
fail() { printf 'check-handoffs: ERROR: %s\n' "$*"; errors=$((errors + 1)); }

if ! head=$(git rev-parse HEAD); then
  printf 'check-handoffs: BLOCKED (HEAD unavailable)\n'
  exit 1
fi
if [[ ! "$head" =~ ^[0-9a-f]{40}$ ]]; then
  printf 'check-handoffs: BLOCKED (invalid HEAD)\n'
  exit 1
fi

YAML_PARSER=$(cat <<'AWK'
function die(message) { print "PARSE_ERROR: " message; failed=1; exit 1 }
function trim(value) { sub(/^ +/, "", value); sub(/ +$/, "", value); return value }
function checked(value) {
  if (index(value, "\t") || index(value, "\r")) die("control character in scalar")
  return value
}
function hex_value(character, position) {
  position = index("0123456789abcdef", tolower(character))
  return position - 1
}
function read_hex_from_value(value, start, count, result, i, character, digit) {
  result = 0
  for (i = 0; i < count; i++) {
    character = substr(value, start + i, 1)
    digit = hex_value(character)
    if (digit < 0) die("invalid hexadecimal escape")
    result = result * 16 + digit
  }
  return result
}
function utf8(code) {
  if (code == 0 || code > 1114111 || (code >= 55296 && code <= 57343)) die("invalid Unicode scalar")
  if (code < 128) return sprintf("%c", code)
  if (code < 2048) return sprintf("%c%c", 192 + int(code / 64), 128 + (code % 64))
  if (code < 65536) return sprintf("%c%c%c", 224 + int(code / 4096), 128 + (int(code / 64) % 64), 128 + (code % 64))
  return sprintf("%c%c%c%c", 240 + int(code / 262144), 128 + (int(code / 4096) % 64), 128 + (int(code / 64) % 64), 128 + (code % 64))
}
function scalar(value, first, last, output, i, escape, code) {
  value = trim(value)
  if (value == "") return ""
  first = substr(value, 1, 1)
  last = substr(value, length(value), 1)
  if (first == "'") {
    if (length(value) < 2 || last != "'") die("unterminated single-quoted scalar")
    output = substr(value, 2, length(value) - 2)
    gsub(/''/, "'", output)
    return checked(output)
  }
  if (first == "\"") {
    if (length(value) < 2 || last != "\"") die("unterminated double-quoted scalar")
    output = ""
    for (i = 2; i < length(value); i++) {
      if (substr(value, i, 1) != "\\") { output = output substr(value, i, 1); continue }
      i++
      escape = substr(value, i, 1)
      if (escape == "\"" || escape == "\\" || escape == "/") output = output escape
      else if (escape == "b") output = output sprintf("%c", 8)
      else if (escape == "f") output = output sprintf("%c", 12)
      else if (escape == "n") output = output "\n"
      else if (escape == "r") output = output "\r"
      else if (escape == "t") output = output "\t"
      else if (escape == "x") { code = read_hex_from_value(value, i + 1, 2); i += 2; output = output utf8(code) }
      else if (escape == "u") { code = read_hex_from_value(value, i + 1, 4); i += 4; output = output utf8(code) }
      else if (escape == "U") { code = read_hex_from_value(value, i + 1, 8); i += 8; output = output utf8(code) }
      else { output = output "\\" escape }
    }
    return checked(output)
  }
  if (first ~ /[&*!>{}\[\],]/) die("unsupported YAML scalar form")
  return checked(value)
}
function finish_command(idx) {
  if (idx < 1) return
  if (!cmd_seen[idx, "command"] || !cmd_seen[idx, "exitCode"] || !cmd_seen[idx, "logPath"] || !cmd_seen[idx, "logBytes"]) die("command record missing mandatory field")
  if (cmd_command[idx] == "" || cmd_log[idx] == "") die("empty command or logPath")
  if (cmd_exit[idx] !~ /^-?[0-9]+$/ || cmd_exit[idx] + 0 > 2147483647 || cmd_exit[idx] + 0 < -2147483648) die("invalid command exitCode: [" cmd_exit[idx] "]")
  if (cmd_bytes[idx] !~ /^(0|[1-9][0-9]*)$/) die("invalid command logBytes: [" cmd_bytes[idx] "]")
}
function set_command(idx, key, value) {
  if (key != "command" && key != "exitCode" && key != "logPath" && key != "logBytes") die("unexpected command field: " key)
  if (cmd_seen[idx, key]) die("duplicate command field: " key)
  cmd_seen[idx, key] = 1
  value = scalar(value)
  if (key == "command") cmd_command[idx] = value
  else if (key == "exitCode") cmd_exit[idx] = value
  else if (key == "logPath") cmd_log[idx] = value
  else cmd_bytes[idx] = value
}
function finish_request(idx) {
  if (idx < 1) return
  if (req_kind[idx] == "") die("openRequest missing kind")
  if (req_kind[idx] != "target-exemption" && req_id[idx] == "") die("openRequest missing BUG/DECISION id")
}
function set_request(idx, key, value) {
  if (key !~ /^[A-Za-z][A-Za-z0-9]*$/) die("invalid openRequest field")
  if (req_seen[idx, key]) die("duplicate openRequest field: " key)
  req_seen[idx, key] = 1
  value = scalar(value)
  if (key == "kind") req_kind[idx] = value
  else if (key == "id") req_id[idx] = value
}
function json_quote(value, output, i, character, code) {
  output = "\""
  for (i = 1; i <= length(value); i++) {
    character = substr(value, i, 1)
    if (character == "\"") output = output "\\\""
    else if (character == "\\") output = output "\\\\"
    else if (character == sprintf("%c", 8)) output = output "\\b"
    else if (character == sprintf("%c", 12)) output = output "\\f"
    else if (character == "\n") output = output "\\n"
    else if (character == "\r") output = output "\\r"
    else if (character == "\t") output = output "\\t"
    else {
      code = ord[character]
      if (code < 32) output = output sprintf("\\u%04x", code)
      else output = output character
    }
  }
  return output "\""
}
function valid_fingerprint(value, i, character, unique) {
  if (value !~ /^[0-9a-f]{64}$/) return 0
  unique = 0
  for (i = 1; i <= length(value); i++) {
    character = substr(value, i, 1)
    if (!seen_hex[character]) { seen_hex[character] = 1; unique++ }
  }
  return unique >= 8
}
function sort_inputs(i, j, key) {
  for (i = 2; i <= input_count; i++) {
    key = input_key[i]
    j = i - 1
    while (j >= 1 && input_key[j] > key) { input_key[j + 1] = input_key[j]; j-- }
    input_key[j + 1] = key
  }
}
# DECISION-058: allow Remove-Item ONLY for the approved isolated-copy root or
# its children. Fail closed on target cleanup, traversal, multiple/other paths,
# or any additional destructive verb.
function strip_literal(haystack, needle, pos) {
  while ((pos = index(haystack, needle)) > 0)
    haystack = substr(haystack, 1, pos - 1) substr(haystack, pos + length(needle))
  return haystack
}
function isolated_remove_ok(command, lc, root, target, probe, n) {
  lc = tolower(command)
  root = "a:\\toolcache\\tmp\\opencode\\clean-copy-decouple"
  target = "a:\\toolcache\\target\\decouple-anything"
  if (index(lc, "remove-item") == 0) return 0
  if (index(lc, root) == 0) return 0
  if (index(lc, target) != 0) return 0
  if (index(lc, "..") != 0) return 0
  probe = lc
  n = gsub(/:/, "", probe)
  if (n != 1) return 0
  probe = strip_literal(lc, "remove-item")
  probe = strip_literal(probe, root)
  if (probe ~ /(^|[^a-z])(cargo[ \t]+clean|clean|cleanup|delete|erase|purge|rmdir|rimraf|del|rm)([^a-z]|$)/) return 0
  return 1
}
BEGIN {
  for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
  mandatory[1] = "role"; mandatory[2] = "wave"; mandatory[3] = "model"; mandatory[4] = "sessionID"
  mandatory[5] = "headSha"; mandatory[6] = "contractVersion"; mandatory[7] = "status"; mandatory[8] = "ownerGlob"
  mandatory[9] = "inputsSha256"; mandatory[10] = "files"; mandatory[11] = "commands"; mandatory[12] = "evidenceFingerprint"
  mandatory[13] = "evidence"; mandatory[14] = "openRequests"
  for (i = 1; i <= 14; i++) required[mandatory[i]] = 1
}
NR == 1 {
  line = $0
  sub(/\r$/, "", line)
  if (line != "---") die("frontmatter must start on line 1")
  front = 1
  next
}
front {
  line = $0
  sub(/\r$/, "", line)
  if (line == "---") { closed = 1; exit }
}
!front { next }
{
  line = $0
  sub(/\r$/, "", line)
  if (fold_key != "") {
    if (line ~ /^[^ ]/) { scalar_value[fold_key] = fold_value; fold_key = "" }
    else { value = line; sub(/^ +/, "", value); fold_value = fold_value (fold_value == "" ? "" : " ") value; next }
  }
  if (line ~ /^[A-Za-z][A-Za-z0-9]*:/) {
    finish_command(cmd_count)
    finish_request(req_count)
    section = ""
    position = index(line, ":")
    key = substr(line, 1, position - 1)
    value = trim(substr(line, position + 1))
    if (top_seen[key]++) die("duplicate top-level key: " key)
    if (required[key] && key != "inputsSha256" && key != "files" && key != "commands" && key != "evidence" && key != "openRequests") {
      if (value ~ /^[>|][-+]?$/) { fold_key = key; fold_value = ""; next }
      scalar_value[key] = scalar(value)
    } else if (key == "inputsSha256" || key == "targetCleanup" || key == "targetPolicy") {
      if (value != "" && value != "{}") die("invalid mapping form for " key)
      section = key
    } else if (key == "files" || key == "commands" || key == "evidence" || key == "openRequests") {
      if (value != "" && value != "[]") die("invalid sequence form for " key)
      section = key
    }
    next
  }
  if (section == "inputsSha256") {
    if (line !~ /^  [^ ]/) die("invalid inputsSha256 entry")
    value = line
    sub(/^  /, "", value)
    position = index(value, ": ")
    if (position < 2) die("invalid inputsSha256 entry")
    key = scalar(substr(value, 1, position - 1))
    value = scalar(substr(value, position + 2))
    if (key == "" || value !~ /^[0-9a-f]{64}$/) die("invalid input hash entry")
    if (input_seen[key]++) die("duplicate input path: " key)
    input_key[++input_count] = key
    input_hash[key] = value
    next
  }
  if (section == "targetCleanup") {
    if (line !~ /^  [^ ]/) die("invalid targetCleanup entry")
    value = line
    sub(/^  /, "", value)
    position = index(value, ": ")
    if (position < 2) die("invalid targetCleanup entry")
    key = substr(value, 1, position - 1)
    if (key != "command" && key != "exitCode" && key != "exempt") die("unexpected targetCleanup field: " key)
    if (cleanup_seen[key]++) die("duplicate targetCleanup field: " key)
    cleanup_seen[key] = 1
    cleanup[key] = scalar(substr(value, position + 2))
    next
  }
  if (section == "targetPolicy") {
    if (line !~ /^  [^ ]/) die("invalid targetPolicy entry")
    value = line
    sub(/^  /, "", value)
    position = index(value, ": ")
    if (position < 2) die("invalid targetPolicy entry")
    key = substr(value, 1, position - 1)
    if (key != "dir" && key != "retained" && key != "exempt") die("unexpected targetPolicy field: " key)
    if (policy_seen[key]++) die("duplicate targetPolicy field: " key)
    policy_seen[key] = 1
    policy[key] = scalar(substr(value, position + 2))
    next
  }
  if (section == "files" || section == "evidence") {
    if (line !~ /^  - /) die("invalid " section " entry")
    value = scalar(substr(line, 5))
    if (value == "") die("empty " section " entry")
    if (section == "files") file_value[++file_count] = value
    else evidence_value[++evidence_count] = value
    next
  }
  if (section == "commands") {
    if (line ~ /^  - /) {
      finish_command(cmd_count)
      cmd_count++
      value = line
      sub(/^  - /, "", value)
      position = index(value, ": ")
      if (position < 2) die("invalid command entry")
      set_command(cmd_count, substr(value, 1, position - 1), substr(value, position + 2))
      next
    }
    if (line ~ /^    [^ ]/) {
      value = line
      sub(/^    /, "", value)
      position = index(value, ": ")
      if (position < 2 || cmd_count < 1) die("invalid command field")
      set_command(cmd_count, substr(value, 1, position - 1), substr(value, position + 2))
      next
    }
    die("invalid commands indentation")
  }
  if (section == "openRequests") {
    if (line ~ /^  - /) {
      finish_request(req_count)
      req_count++
      value = line
      sub(/^  - /, "", value)
      position = index(value, ": ")
      if (position < 2) die("invalid openRequest entry")
      set_request(req_count, substr(value, 1, position - 1), substr(value, position + 2))
      next
    }
    if (line ~ /^    [^ ]/) {
      value = line
      sub(/^    /, "", value)
      position = index(value, ": ")
      if (position < 2 || req_count < 1) die("invalid openRequest field")
      set_request(req_count, substr(value, 1, position - 1), substr(value, position + 2))
      next
    }
    die("invalid openRequests indentation")
  }
}
END {
  if (failed) exit 1
  if (!closed) die("frontmatter closing delimiter missing")
  if (fold_key != "") scalar_value[fold_key] = fold_value
  finish_command(cmd_count)
  finish_request(req_count)
  for (i = 1; i <= 14; i++) if (!top_seen[mandatory[i]]) die("missing mandatory key: " mandatory[i])
  if (scalar_value["role"] !~ /^[a-z][a-z0-9-]*$/) die("role must be lowercase")
  if (scalar_value["wave"] !~ /^(W0|W1a|W1b|W2a|W2b|W2c|W3|W4|W5)$/) die("invalid wave")
  legacy_model = 0
  if (scalar_value["model"] == "opencode-go/hungerg-free") legacy_model = 1
  else if (scalar_value["model"] != "opencode-go/hy4-flash-free#high") die("invalid model")
  if (scalar_value["sessionID"] !~ /^ses_[A-Za-z0-9]+$/) die("invalid sessionID")
  if (scalar_value["headSha"] !~ /^[0-9a-f]{40}$/) die("invalid headSha")
  if (scalar_value["contractVersion"] != "v1.0.0") die("contractVersion mismatch")
  if (scalar_value["status"] != "DONE" && scalar_value["status"] != "BLOCKED" && scalar_value["status"] != "PARTIAL") die("invalid status")
  if (scalar_value["ownerGlob"] == "") die("empty ownerGlob")
  if (!valid_fingerprint(scalar_value["evidenceFingerprint"])) die("invalid or placeholder evidenceFingerprint")
  if (input_count < 1 || file_count < 1 || cmd_count < 1 || evidence_count < 1) die("empty mandatory evidence collection")
  has_exemption = 0
  for (i = 1; i <= req_count; i++) {
    if (req_kind[i] != "target-exemption" && req_id[i] !~ /^(BUG|DECISION)-[0-9][0-9][0-9]$/) die("openRequest lacks valid BUG/DECISION id")
    if (req_kind[i] == "target-exemption") has_exemption = 1
  }
  if (legacy_model) {
    if (top_seen["targetPolicy"]) die("grandfathered handoff cannot carry targetPolicy")
    if (!top_seen["targetCleanup"]) die("grandfathered handoff requires targetCleanup")
    if (!cleanup_seen["command"] || !cleanup_seen["exitCode"] || !cleanup_seen["exempt"]) die("targetCleanup missing mandatory field")
    if (cleanup["command"] == "" || cleanup["exitCode"] !~ /^-?[0-9]+$/) die("invalid targetCleanup")
    exempt = tolower(cleanup["exempt"])
    if (exempt != "true" && exempt != "false") die("targetCleanup exempt must be boolean")
    if (exempt == "true" && !has_exemption) die("target exemption request missing")
  } else {
    if (top_seen["targetCleanup"]) die("post-directive handoff cannot carry targetCleanup")
    if (!top_seen["targetPolicy"]) die("post-directive handoff requires targetPolicy")
    if (!policy_seen["dir"] || !policy_seen["retained"] || !policy_seen["exempt"]) die("targetPolicy missing mandatory field")
    if (policy["dir"] != "A:\\ToolCache\\target\\decouple-anything") die("targetPolicy dir mismatch")
    retained = tolower(policy["retained"])
    exempt = tolower(policy["exempt"])
    if (retained != "true" || exempt != "true") die("targetPolicy must be retained and exempt")
    for (i = 1; i <= cmd_count; i++) {
      lower_command = tolower(cmd_command[i])
      # DECISION-058: allow only the approved isolated-copy Remove-Item; every
      # other deletion/cleanup command still fails closed.
      if (isolated_remove_ok(cmd_command[i])) continue
      # DECISION-036: --no-clean prevents cleanup; exempt only that exact token.
      retention_probe = lower_command
      gsub(/--no-clean/, "", retention_probe)
      if (retention_probe ~ /(^|[^a-z])(cargo[ \t]+clean|clean|cleanup|delete|remove|erase|purge|rmdir|rimraf|del|rm)([^a-z]|$)/) die("clean or deletion command cannot be retention evidence")
    }
  }
  order[1] = "role"; order[2] = "wave"; order[3] = "model"; order[4] = "sessionID"; order[5] = "headSha"
  order[6] = "contractVersion"; order[7] = "status"; order[8] = "ownerGlob"; order[9] = "evidenceFingerprint"
  for (i = 1; i <= 9; i++) printf "SCALAR\t%s\t%s\n", order[i], scalar_value[order[i]]
  sort_inputs()
  for (i = 1; i <= input_count; i++) printf "INPUT\t%s\t%s\n", input_key[i], input_hash[input_key[i]]
  for (i = 1; i <= file_count; i++) printf "FILE\t%d\t%s\n", i, file_value[i]
  for (i = 1; i <= cmd_count; i++) printf "COMMAND\t%d\t%s\t%s\t%s\t%s\n", i, cmd_command[i], cmd_exit[i], cmd_log[i], cmd_bytes[i]
  for (i = 1; i <= evidence_count; i++) printf "EVIDENCE\t%d\t%s\n", i, evidence_value[i]
  for (i = 1; i <= req_count; i++) printf "REQUEST\t%d\t%s\t%s\n", i, req_kind[i], req_id[i]
  if (legacy_model) printf "CLEANUP\t%s\t%s\t%s\n", cleanup["command"], cleanup["exitCode"], exempt
  else printf "POLICY\t%s\t%s\t%s\n", policy["dir"], retained, exempt
  canonical = "["
  for (i = 1; i <= cmd_count; i++) {
    if (i > 1) canonical = canonical ","
    canonical = canonical "{\"command\":" json_quote(cmd_command[i]) ",\"exitCode\":" cmd_exit[i] ",\"logBytes\":" cmd_bytes[i] ",\"logPath\":" json_quote(cmd_log[i]) "}"
  }
  canonical = canonical "]"
  printf "CANONICAL\t%s\n", canonical
}
AWK
)

JSON_PARSER=$(cat <<'AWK'
function die(message) { print "PARSE_ERROR: " message; failed=1; exit 1 }
function skip_ws() { while (substr(text, cursor, 1) ~ /^[ \t\r\n]$/) cursor++ }
function hex_value(character, position) { position = index("0123456789abcdef", tolower(character)); return position - 1 }
function read_hex(count, value, i, character, digit) {
  value = 0
  for (i = 0; i < count; i++) {
    character = substr(text, cursor, 1)
    digit = hex_value(character)
    if (digit < 0) die("invalid JSON Unicode escape")
    value = value * 16 + digit
    cursor++
  }
  return value
}
function utf8(code) {
  if (code == 0 || code > 1114111 || (code >= 55296 && code <= 57343)) die("invalid Unicode scalar")
  if (code < 128) return sprintf("%c", code)
  if (code < 2048) return sprintf("%c%c", 192 + int(code / 64), 128 + (code % 64))
  if (code < 65536) return sprintf("%c%c%c", 224 + int(code / 4096), 128 + (int(code / 64) % 64), 128 + (code % 64))
  return sprintf("%c%c%c%c", 240 + int(code / 262144), 128 + (int(code / 4096) % 64), 128 + (int(code / 64) % 64), 128 + (code % 64))
}
function parse_string(output, character, escape, code, low) {
  if (substr(text, cursor, 1) != "\"") die("expected JSON string")
  cursor++
  output = ""
  while (cursor <= length(text)) {
    character = substr(text, cursor, 1)
    if (character == "\"") { cursor++; return output }
    if (character == "\\") {
      cursor++
      escape = substr(text, cursor, 1)
      cursor++
      if (escape == "\"" || escape == "\\" || escape == "/") output = output escape
      else if (escape == "b") output = output sprintf("%c", 8)
      else if (escape == "f") output = output sprintf("%c", 12)
      else if (escape == "n") output = output "\n"
      else if (escape == "r") output = output "\r"
      else if (escape == "t") output = output "\t"
      else if (escape == "u") {
        code = read_hex(4)
        if (code >= 55296 && code <= 56319) {
          if (substr(text, cursor, 2) != "\\u") die("missing low surrogate")
          cursor += 2
          low = read_hex(4)
          if (low < 56320 || low > 57343) die("invalid low surrogate")
          code = 65536 + (code - 55296) * 1024 + (low - 56320)
        } else if (code >= 56320 && code <= 57343) die("unexpected low surrogate")
        output = output utf8(code)
      } else die("invalid JSON escape")
    } else {
      if (ord[character] < 32) die("unescaped JSON control character")
      output = output character
      cursor++
    }
  }
  die("unterminated JSON string")
}
function parse_number(raw) {
  if (!match(substr(text, cursor), /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/)) die("invalid JSON number")
  raw = substr(text, cursor, RLENGTH)
  cursor += RLENGTH
  character = substr(text, cursor, 1)
  if (character !~ /^[ \t\r\n,\]}]*$/) die("invalid JSON number delimiter")
  return raw
}
function parse_value(base, character) {
  skip_ws()
  character = substr(text, cursor, 1)
  if (character == "\"") { value[base] = parse_string(); type[base] = "string"; return }
  if (character == "{") { parse_object(base); return }
  if (character == "[") { parse_array(base); return }
  if (character == "-" || character ~ /^[0-9]$/) { value[base] = parse_number(); type[base] = "number"; return }
  if (substr(text, cursor, 4) == "true") { cursor += 4; value[base] = "true"; type[base] = "boolean"; return }
  if (substr(text, cursor, 5) == "false") { cursor += 5; value[base] = "false"; type[base] = "boolean"; return }
  if (substr(text, cursor, 4) == "null") { cursor += 4; value[base] = "null"; type[base] = "null"; return }
  die("unexpected JSON token")
}
function parse_object(base, key, child) {
  cursor++
  type[base] = "object"
  object_count[base] = 0
  skip_ws()
  if (substr(text, cursor, 1) == "}") { cursor++; return }
  while (cursor <= length(text)) {
    skip_ws()
    key = parse_string()
    if ((base SUBSEP key) in member) die("duplicate JSON key: " key)
    member[base, key] = 1
    object_keys[base, ++object_count[base]] = key
    skip_ws()
    if (substr(text, cursor, 1) != ":") die("missing JSON colon")
    cursor++
    parse_value(base SUBSEP key)
    skip_ws()
    character = substr(text, cursor, 1)
    if (character == "}") { cursor++; return }
    if (character != ",") die("missing JSON object comma")
    cursor++
  }
  die("unterminated JSON object")
}
function parse_array(base, idx) {
  cursor++
  type[base] = "array"
  array_count[base] = 0
  skip_ws()
  if (substr(text, cursor, 1) == "]") { cursor++; return }
  while (cursor <= length(text)) {
    array_count[base]++
    parse_value(base SUBSEP array_count[base])
    skip_ws()
    character = substr(text, cursor, 1)
    if (character == "]") { cursor++; return }
    if (character != ",") die("missing JSON array comma")
    cursor++
  }
  die("unterminated JSON array")
}
function get_string(base, key, child) {
  child = base SUBSEP key
  if (type[child] != "string") die("missing or non-string field: " key)
  return value[child]
}
function get_integer(base, key, child, raw) {
  child = base SUBSEP key
  raw = value[child]
  if (type[child] != "number" || raw !~ /^-?[0-9]+$/) die("missing or non-integer field: " key)
  return raw
}
function checked(output) {
  if (index(output, "\t") || index(output, "\r")) die("control character in emitted field")
  return output
}
function json_quote(output, i, character, code) {
  output = "\""
  for (i = 1; i <= length(value_to_quote); i++) {
    character = substr(value_to_quote, i, 1)
    if (character == "\"") output = output "\\\""
    else if (character == "\\") output = output "\\\\"
    else if (character == sprintf("%c", 8)) output = output "\\b"
    else if (character == sprintf("%c", 12)) output = output "\\f"
    else if (character == "\n") output = output "\\n"
    else if (character == "\r") output = output "\\r"
    else if (character == "\t") output = output "\\t"
    else { code = ord[character]; if (code < 32) output = output sprintf("\\u%04x", code); else output = output character }
  }
  return output "\""
}
function valid_fingerprint(output, i, character, unique) {
  if (output !~ /^[0-9a-f]{64}$/) return 0
  unique = 0
  for (i = 1; i <= length(output); i++) {
    character = substr(output, i, 1)
    if (!seen_hex[character]) { seen_hex[character] = 1; unique++ }
  }
  return unique >= 8
}
function sort_inputs(base, i, j, key, count) {
  base = "$" SUBSEP "inputsSha256"
  count = object_count[base]
  for (i = 1; i <= count; i++) sorted[i] = object_keys[base, i]
  for (i = 2; i <= count; i++) {
    key = sorted[i]
    j = i - 1
    while (j >= 1 && sorted[j] > key) { sorted[j + 1] = sorted[j]; j-- }
    sorted[j + 1] = key
  }
  return count
}
# DECISION-058: allow Remove-Item ONLY for the approved isolated-copy root or
# its children. Fail closed on target cleanup, traversal, multiple/other paths,
# or any additional destructive verb.
function strip_literal(haystack, needle, pos) {
  while ((pos = index(haystack, needle)) > 0)
    haystack = substr(haystack, 1, pos - 1) substr(haystack, pos + length(needle))
  return haystack
}
function isolated_remove_ok(command, lc, root, target, probe, n) {
  lc = tolower(command)
  root = "a:\\toolcache\\tmp\\opencode\\clean-copy-decouple"
  target = "a:\\toolcache\\target\\decouple-anything"
  if (index(lc, "remove-item") == 0) return 0
  if (index(lc, root) == 0) return 0
  if (index(lc, target) != 0) return 0
  if (index(lc, "..") != 0) return 0
  probe = lc
  n = gsub(/:/, "", probe)
  if (n != 1) return 0
  probe = strip_literal(lc, "remove-item")
  probe = strip_literal(probe, root)
  if (probe ~ /(^|[^a-z])(cargo[ \t]+clean|clean|cleanup|delete|erase|purge|rmdir|rimraf|del|rm)([^a-z]|$)/) return 0
  return 1
}
BEGIN { for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i }
{ text = text $0 "\n" }
END {
  if (failed) exit 1
  cursor = 1
  parse_value("$")
  skip_ws()
  if (cursor <= length(text)) die("trailing JSON content")
  root = "$"
  if (type[root] != "object") die("receipt root must be an object")
  fields[1] = "role"; fields[2] = "wave"; fields[3] = "model"; fields[4] = "sessionID"; fields[5] = "headSha"
  fields[6] = "contractVersion"; fields[7] = "status"; fields[8] = "ownerGlob"; fields[9] = "evidenceFingerprint"
  for (i = 1; i <= 9; i++) {
    field = get_string(root, fields[i])
    if (fields[i] == "role" && field !~ /^[a-z][a-z0-9-]*$/) die("receipt role must be lowercase")
    if (fields[i] == "wave" && field !~ /^(W0|W1a|W1b|W2a|W2b|W2c|W3|W4|W5)$/) die("invalid receipt wave")
    if (fields[i] == "model") {
      receipt_model = field
      if (field != "opencode-go/hungerg-free" && field != "opencode-go/hy4-flash-free#high") die("receipt model mismatch")
    }
    if (fields[i] == "sessionID" && field !~ /^ses_[A-Za-z0-9]+$/) die("invalid receipt sessionID")
    if (fields[i] == "headSha" && field !~ /^[0-9a-f]{40}$/) die("invalid receipt headSha")
    if (fields[i] == "contractVersion" && field != "v1.0.0") die("receipt contractVersion mismatch")
    if (fields[i] == "status" && field != "DONE" && field != "BLOCKED" && field != "PARTIAL") die("invalid receipt status")
    if (fields[i] == "ownerGlob" && field == "") die("empty receipt ownerGlob")
    if (fields[i] == "evidenceFingerprint" && !valid_fingerprint(field)) die("invalid receipt fingerprint")
    printf "SCALAR\t%s\t%s\n", fields[i], checked(field)
  }
  inputs = root SUBSEP "inputsSha256"
  if (type[inputs] != "object" || object_count[inputs] < 1) die("receipt inputsSha256 missing")
  input_count = sort_inputs()
  for (i = 1; i <= input_count; i++) {
    key = sorted[i]
    hash = get_string(inputs, key)
    if (hash !~ /^[0-9a-f]{64}$/) die("invalid receipt input hash")
    printf "INPUT\t%s\t%s\n", checked(key), hash
  }
  files = root SUBSEP "files"
  if (type[files] != "array" || array_count[files] < 1) die("receipt files missing")
  for (i = 1; i <= array_count[files]; i++) printf "FILE\t%d\t%s\n", i, checked(get_string(files, i))
  commands = root SUBSEP "commands"
  if (type[commands] != "array" || array_count[commands] < 1) die("receipt commands missing")
  for (i = 1; i <= array_count[commands]; i++) {
    command_base = commands SUBSEP i
    if (type[command_base] != "object" || object_count[command_base] != 4) die("receipt command must have exactly four fields")
    command = checked(get_string(command_base, "command"))
    exit_code = get_integer(command_base, "exitCode")
    log_bytes = get_integer(command_base, "logBytes")
    log_path = checked(get_string(command_base, "logPath"))
    if (command == "" || log_path == "" || exit_code + 0 > 2147483647 || exit_code + 0 < -2147483648) die("invalid receipt command")
    printf "COMMAND\t%d\t%s\t%s\t%s\t%s\n", i, command, exit_code, log_path, log_bytes
  }
  evidence = root SUBSEP "evidence"
  if (type[evidence] != "array" || array_count[evidence] < 1) die("receipt evidence missing")
  for (i = 1; i <= array_count[evidence]; i++) printf "EVIDENCE\t%d\t%s\n", i, checked(get_string(evidence, i))
  requests = root SUBSEP "openRequests"
  if (type[requests] != "array") die("receipt openRequests missing")
  for (i = 1; i <= array_count[requests]; i++) {
    request_base = requests SUBSEP i
    if (type[request_base] != "object") die("invalid receipt openRequest")
    kind = checked(get_string(request_base, "kind"))
    id = ""
    if ((request_base SUBSEP "id") in member) id = checked(get_string(request_base, "id"))
    if (kind != "target-exemption" && id !~ /^(BUG|DECISION)-[0-9][0-9][0-9]$/) die("receipt openRequest lacks BUG/DECISION id")
    printf "REQUEST\t%d\t%s\t%s\n", i, kind, id
  }
  if (receipt_model == "opencode-go/hungerg-free") {
    cleanup = root SUBSEP "targetCleanup"
    if ((root SUBSEP "targetPolicy") in member) die("grandfathered receipt cannot carry targetPolicy")
    if (type[cleanup] != "object" || object_count[cleanup] != 3) die("receipt targetCleanup must have exactly three fields")
    cleanup_command = checked(get_string(cleanup, "command"))
    cleanup_exit = get_integer(cleanup, "exitCode")
    cleanup_exempt = value[cleanup SUBSEP "exempt"]
    if (type[cleanup SUBSEP "exempt"] != "boolean" || cleanup_command == "") die("invalid receipt targetCleanup")
    printf "CLEANUP\t%s\t%s\t%s\n", cleanup_command, cleanup_exit, cleanup_exempt
  } else {
    if ((root SUBSEP "targetCleanup") in member) die("post-directive receipt cannot carry targetCleanup")
    policy = root SUBSEP "targetPolicy"
    if (type[policy] != "object" || object_count[policy] != 3) die("receipt targetPolicy must have exactly three fields")
    policy_dir = checked(get_string(policy, "dir"))
    if (policy_dir != "A:\\ToolCache\\target\\decouple-anything") die("receipt targetPolicy dir mismatch")
    if (type[policy SUBSEP "retained"] != "boolean" || value[policy SUBSEP "retained"] != "true") die("receipt targetPolicy must be retained")
    if (type[policy SUBSEP "exempt"] != "boolean" || value[policy SUBSEP "exempt"] != "true") die("receipt targetPolicy must be exempt")
    for (i = 1; i <= array_count[commands]; i++) {
      lower_command = tolower(value[commands SUBSEP i SUBSEP "command"])
      # DECISION-058: allow only the approved isolated-copy Remove-Item; every
      # other deletion/cleanup command still fails closed.
      if (isolated_remove_ok(value[commands SUBSEP i SUBSEP "command"])) continue
      # DECISION-036: --no-clean prevents cleanup; exempt only that exact token.
      retention_probe = lower_command
      gsub(/--no-clean/, "", retention_probe)
      if (retention_probe ~ /(^|[^a-z])(cargo[ \t]+clean|clean|cleanup|delete|remove|erase|purge|rmdir|rimraf|del|rm)([^a-z]|$)/) die("receipt clean or deletion command cannot be retention evidence")
    }
    printf "POLICY\t%s\ttrue\ttrue\n", policy_dir
  }
  canonical = "["
  for (i = 1; i <= array_count[commands]; i++) {
    command_base = commands SUBSEP i
    if (i > 1) canonical = canonical ","
    value_to_quote = value[command_base SUBSEP "command"]
    command_json = json_quote()
    value_to_quote = value[command_base SUBSEP "logPath"]
    canonical = canonical "{\"command\":" command_json ",\"exitCode\":" value[command_base SUBSEP "exitCode"] ",\"logBytes\":" value[command_base SUBSEP "logBytes"] ",\"logPath\":" json_quote() "}"
  }
  canonical = canonical "]"
  printf "CANONICAL\t%s\n", canonical
}
AWK
)

handoffs=(handoff/*/*.done.md)
if [[ "${#handoffs[@]}" -eq 0 ]]; then
  fail "no handoff/*/*.done.md files discovered"
fi

declare -A seen_handoffs=()
for handoff in "${handoffs[@]}"; do
  if [[ "$handoff" == "handoff/w0/location.done.md" ]]; then
    # DECISION-027: this proof is historical evidence. Its headSha is the fixed
    # bootstrap commit and is never compared to the current repository HEAD.
    bootstrap_head=464ee3985b7efa3386bc92519f6782d2fe96be03
    bootstrap_dir='A:\Projects\Active\decouple-anything\Internal'
    if [[ ! "$bootstrap_head" =~ ^[0-9a-f]{40}$ ]]; then
      fail "DECISION-027 bootstrap headSha constant is invalid"
      continue
    fi
    if ! location_proof=$(BOOTSTRAP_DIR="$bootstrap_dir" BOOTSTRAP_HEAD="$bootstrap_head" awk '
      function die(message) { print "LOCATION_ERROR: " message; failed=1; exit 1 }
      NR == 1 { if ($0 != "---") die("frontmatter must start on line 1"); front=1; next }
      front && $0 == "---" { closed=1; front=0; next }
      !front { body=body $0 "\n"; next }
      front {
        line=$0
        sub(/\r$/, "", line)
        if (index(line, ":") == 0) next
        key=substr(line, 1, index(line, ":") - 1)
        value=substr(line, index(line, ":") + 1)
        sub(/^ +/, "", value)
        sub(/ +$/, "", value)
        if (key == "role") role=value
        else if (key == "wave") wave=value
        else if (key == "model") model=value
        else if (key == "status") status=value
        else if (key == "headSha") headsha=value
      }
      END {
        if (failed) exit 1
        if (!closed) die("frontmatter closing delimiter missing")
        if (role != "architect") die("role must be architect")
        if (wave != "W0") die("wave must be W0")
        if (model != "opencode-go/hungerg-free") die("historical model must be opencode-go/hungerg-free")
        if (status != "DONE") die("status must be DONE")
        if (headsha != "" && headsha != ENVIRON["BOOTSTRAP_HEAD"]) die("recorded headSha differs from bootstrap headSha")
        if (index(body, ENVIRON["BOOTSTRAP_DIR"]) == 0) die("absolute verified directory missing from body")
        print "LOCATION_EXCEPTION\tarchitect\tW0\topencode-go/hungerg-free\tDONE"
      }
    ' "$handoff"); then
      fail "$handoff is not a valid DECISION-027 bootstrap proof"
      printf '%s\n' "$location_proof"
      continue
    fi
    continue
  fi
  if ! frontmatter=$(awk "$YAML_PARSER" "$handoff"); then
    fail "$handoff has malformed or incomplete frontmatter"
    printf '%s\n' "$frontmatter"
    continue
  fi

  role=$(printf '%s\n' "$frontmatter" | awk -F '\t' '$1 == "SCALAR" && $2 == "role" {print $3}')
  wave=$(printf '%s\n' "$frontmatter" | awk -F '\t' '$1 == "SCALAR" && $2 == "wave" {print $3}')
  wave_lc=${wave,,}
  role_lc=${role,,}
  expected_handoff="handoff/$wave_lc/$role_lc.done.md"
  receipt_path="handoff/receipts/$wave_lc/$role_lc.json"
  canonical_path="reports/$role_lc/$wave_lc/evidence-canonical.json"

  if [[ "$handoff" != "$expected_handoff" ]]; then
    fail "$handoff does not match DECISION-009 derived path $expected_handoff"
  fi
  if [[ "$role" != "$role_lc" ]]; then
    fail "$handoff role is not lowercase"
  fi
  if [[ -n "${seen_handoffs[$role_lc/$wave_lc]:-}" ]]; then
    fail "duplicate handoff identity $role_lc/$wave_lc"
  fi
  seen_handoffs["$role_lc/$wave_lc"]=1
  recorded_head=$(printf '%s\n' "$frontmatter" | awk -F '\t' '$1 == "SCALAR" && $2 == "headSha" {print $3}')
  if [[ "$recorded_head" != "$head" ]]; then
    fail "$handoff has stale headSha $recorded_head (current $head)"
  fi

  if [[ ! -f "$receipt_path" ]]; then
    fail "$handoff missing derived receipt $receipt_path"
    continue
  fi
  if ! receipt=$(awk "$JSON_PARSER" "$receipt_path"); then
    fail "$receipt_path has malformed or incomplete JSON"
    printf '%s\n' "$receipt"
    continue
  fi
  if [[ "$frontmatter" != "$receipt" ]]; then
    fail "$handoff and receipt records differ"
  fi

  while IFS=$'\t' read -r tag idx command exit_code log_path log_bytes; do
    [[ "$tag" == COMMAND ]] || continue
    case "$log_path" in
      reports/"$role_lc"/"$wave_lc"/*) ;;
      *) fail "$handoff logPath is outside its role/wave report scope: $log_path"; continue ;;
    esac
    if [[ "$log_path" == *'/../'* || "$log_path" == *'/..' || "$log_path" == '../'* || "$log_path" == /* || "$log_path" == *'\'* ]]; then
      fail "$handoff has unsafe logPath: $log_path"
      continue
    fi
    if [[ ! -f "$log_path" ]]; then
      fail "$handoff command log is missing: $log_path"
      continue
    fi
    actual_bytes=$(wc -c < "$log_path")
    actual_bytes=${actual_bytes//[[:space:]]/}
    if [[ "$actual_bytes" != "$log_bytes" ]]; then
      fail "$handoff log byte mismatch for $log_path: receipt $log_bytes, actual $actual_bytes"
    fi
  done <<< "$frontmatter"

  if [[ ! -f "$canonical_path" ]]; then
    fail "$handoff missing derived canonical evidence $canonical_path"
    continue
  fi
  fingerprint=$(printf '%s\n' "$frontmatter" | awk -F '\t' '$1 == "SCALAR" && $2 == "evidenceFingerprint" {print $3}')
  canonical=$(printf '%s\n' "$frontmatter" | awk -F '\t' '$1 == "CANONICAL" {print $2}')
  generated_hash=$(printf '%s' "$canonical" | sha256sum | awk '{print $1}')
  file_hash=$(sha256sum "$canonical_path" | awk '{print $1}')
  if [[ "$generated_hash" != "$fingerprint" ]]; then
    fail "$handoff command records do not reproduce evidenceFingerprint"
  fi
  if [[ "$file_hash" != "$fingerprint" ]]; then
    fail "$canonical_path hash does not equal evidenceFingerprint"
  fi

  while IFS=$'\t' read -r tag idx kind request_id; do
    [[ "$tag" == REQUEST ]] || continue
    if [[ "$kind" != target-exemption && ! -f "orchestration/$request_id.md" ]]; then
      fail "$handoff openRequest references absent orchestration/$request_id.md"
    fi
  done <<< "$frontmatter"
done

if [[ "$errors" -ne 0 ]]; then
  printf 'check-handoffs: BLOCKED (%d violations across %d discovered handoffs)\n' "$errors" "${#handoffs[@]}"
  exit 1
fi
printf 'check-handoffs: %d handoffs have matching receipts, logs, canonical JCS evidence, requests, and current HEAD\n' "${#handoffs[@]}"

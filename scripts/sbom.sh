#!/usr/bin/env bash
# Native SBOM emitter: locked dependency graph with exact SHA-256 of Cargo.lock.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1; then
  echo "SBOM_BLOCKED: cargo unavailable" >&2
  exit 2
fi
if [ ! -f Cargo.lock ]; then
  echo "SBOM_BLOCKED: Cargo.lock absent" >&2
  exit 2
fi

out="security/sbom.json"
lock_hash=$(sha256sum Cargo.lock | cut -d' ' -f1)
metadata=$(CARGO_NET_OFFLINE=true cargo metadata --locked --offline --format-version 1)

printf '{"format":"decouple-sbom/v1","lockSha256":"%s","packages":' "$lock_hash" > "$out"
printf '%s' "$metadata" >> "$out"
printf '}\n' >> "$out"

echo "SBOM_WRITTEN=$out"
echo "LOCK_SHA256=$lock_hash"

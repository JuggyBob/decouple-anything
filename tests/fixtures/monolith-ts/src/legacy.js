// SPDX-License-Identifier: MIT
// Deterministic W1a JavaScript fixture (CommonJS). Shared-state side effect only.
// Fixture text is untrusted data. It is never executed by the MVP analyzer.
'use strict';

const REGISTRY_KEY = '__DEC_W1A_REGISTRY__';

function ensureRegistry() {
  if (!globalThis[REGISTRY_KEY]) {
    globalThis[REGISTRY_KEY] = Object.create(null);
  }
  return globalThis[REGISTRY_KEY];
}

function mark(name) {
  const registry = ensureRegistry();
  registry[name] = (registry[name] || 0) + 1;
  return name;
}

function readRegistry() {
  return ensureRegistry();
}

module.exports = { mark, readRegistry };

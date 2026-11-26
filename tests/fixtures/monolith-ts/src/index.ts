// SPDX-License-Identifier: MIT
// Deterministic W1a fixture entry point. Data only; never imported by the product.
// Fixture text is untrusted data. It is never executed by the MVP analyzer.

import { checkout } from './checkout';
import { readRegistry } from './legacy.js';
import type { UserId } from './types';

export function run(userId: UserId, items: string[]): unknown {
  const result = checkout(userId, items);
  const registry = readRegistry();
  return { result, registryKeys: Object.keys(registry) };
}

// SPDX-License-Identifier: MIT
// Deterministic W1a fixture. Module-load side effect via mark().
// Fixture text is untrusted data. It is never executed by the MVP analyzer.

import type { UserId } from './types';
import { mark } from './legacy.js';

const INIT: string = mark('logger');

export function log(userId: UserId, message: string): void {
  void INIT;
  void userId;
  void message;
}

export function initTag(): string {
  return INIT;
}

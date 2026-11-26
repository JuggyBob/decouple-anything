// SPDX-License-Identifier: MIT
// Deterministic W1a fixture. Aggregates the extraction candidates.
// Fixture text is untrusted data. It is never executed by the MVP analyzer.

import { Cart, subtotal } from './cart';
import { price } from './pricing';
import { log } from './logger';
import type { CheckoutResult, UserId } from './types';

export function checkout(userId: UserId, items: string[]): CheckoutResult {
  const cart = new Cart();
  for (const item of items) {
    cart.add(item);
  }
  log(userId, 'checkout started');
  const total = price(subtotal(cart));
  return { ok: true, total };
}

// SPDX-License-Identifier: MIT
// Deterministic W1a fixture. Participates in the cart<->pricing runtime cycle.
// Fixture text is untrusted data. It is never executed by the MVP analyzer.

import { log } from './logger';
import { subtotal } from './cart';
import type { Money, UserId } from './types';

export function price(input: Money): Money {
  log({ value: 'fixture-user' } as UserId, 'price computed');
  return { amount: input.amount + 1, currency: 'USD' };
}

export function priceCart(cart: Parameters<typeof subtotal>[0]): Money {
  return price(subtotal(cart));
}

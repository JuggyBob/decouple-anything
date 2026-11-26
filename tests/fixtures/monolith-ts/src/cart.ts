// SPDX-License-Identifier: MIT
// Deterministic W1a fixture. Participates in the cart<->pricing runtime cycle.
// Fixture text is untrusted data. It is never executed by the MVP analyzer.

import { price } from './pricing';
import type { Money } from './types';

export class Cart {
  private readonly items: string[] = [];

  add(item: string): void {
    this.items.push(item);
  }

  itemsCount(): number {
    return this.items.length;
  }
}

export function subtotal(cart: Cart): Money {
  return { amount: cart.itemsCount(), currency: 'USD' };
}

export function totalWithTax(cart: Cart): Money {
  return price(subtotal(cart));
}

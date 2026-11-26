// SPDX-License-Identifier: MIT
// Deterministic W1a fixture. Type declarations only; no runtime side effects.
// Fixture text is untrusted data. It is never executed by the MVP analyzer.

export interface UserId {
  readonly value: string;
}

export interface Money {
  readonly amount: number;
  readonly currency: 'USD';
}

export type CheckoutResult =
  | { readonly ok: true; readonly total: Money }
  | { readonly ok: false; readonly reason: string };

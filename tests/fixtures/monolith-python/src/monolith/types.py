# SPDX-License-Identifier: MIT
"""Deterministic W1a fixture: type declarations only, no runtime side effects."""

from __future__ import annotations

from typing import TypedDict


class UserId(TypedDict):
    value: str


class Money(TypedDict):
    amount: int
    currency: str


class CheckoutResult(TypedDict):
    ok: bool
    total: Money

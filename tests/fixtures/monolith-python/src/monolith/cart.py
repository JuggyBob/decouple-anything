# SPDX-License-Identifier: MIT
"""Deterministic W1a fixture: cart<->pricing runtime cycle."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .pricing import price

if TYPE_CHECKING:
    from .types import Money


class Cart:
    def __init__(self) -> None:
        self._items: list[str] = []

    def add(self, item: str) -> None:
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)


def subtotal(cart: Cart) -> Money:
    return {"amount": cart.count(), "currency": "USD"}


def total_with_tax(cart: Cart) -> Money:
    return price(subtotal(cart))

# SPDX-License-Identifier: MIT
"""Deterministic W1a fixture: aggregation of extraction candidates."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .cart import Cart, subtotal
from .logging_util import log
from .pricing import price

if TYPE_CHECKING:
    from .types import CheckoutResult, UserId


def checkout(user_id: UserId, items: list[str]) -> CheckoutResult:
    cart = Cart()
    for item in items:
        cart.add(item)
    log(user_id, "checkout started")
    total = price(subtotal(cart))
    return {"ok": True, "total": total}

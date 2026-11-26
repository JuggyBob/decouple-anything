# SPDX-License-Identifier: MIT
"""Deterministic W1a fixture: cart<->pricing runtime cycle."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .cart import subtotal
from .logging_util import log

if TYPE_CHECKING:
    from .types import Money, UserId


def price(value: Money) -> Money:
    log({"value": "fixture-user"}, "price computed")
    return {"amount": value["amount"] + 1, "currency": "USD"}

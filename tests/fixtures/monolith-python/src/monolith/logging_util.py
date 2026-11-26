# SPDX-License-Identifier: MIT
"""Deterministic W1a fixture: type-only import plus runtime mark() call."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .registry import mark

if TYPE_CHECKING:
    from .types import UserId

INIT: str = mark("logging_util")


def log(user_id: UserId, message: str) -> None:
    assert INIT
    assert user_id
    assert message
    return None

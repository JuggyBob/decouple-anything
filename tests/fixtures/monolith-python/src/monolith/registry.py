# SPDX-License-Identifier: MIT
"""Deterministic W1a fixture: module-level shared-state side effect."""

from __future__ import annotations

_REGISTRY: dict[str, int] = {}
_REGISTRY["boot"] = 1  # deterministic import-time side effect


def mark(name: str) -> str:
    _REGISTRY[name] = _REGISTRY.get(name, 0) + 1
    return name


def read_registry() -> dict[str, int]:
    return dict(_REGISTRY)

# SPDX-License-Identifier: MIT
"""Deterministic W1a fixture entry module (never executed by the product)."""

from .checkout import checkout
from .registry import read_registry


def main() -> dict[str, object]:
    result = checkout({"value": "fixture-user"}, ["alpha", "beta"])
    return {"result": result, "registry": read_registry()}

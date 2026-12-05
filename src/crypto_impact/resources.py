"""Access to the data files shipped inside the package."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import Any

import yaml

DATA: Traversable = files("crypto_impact") / "data"


def data_path(*parts: str) -> Traversable:
    return DATA.joinpath(*parts)


def read_text(*parts: str) -> str:
    return data_path(*parts).read_text(encoding="utf-8")


@cache
def load_json(*parts: str) -> Any:
    """Load a packaged JSON file. The result is cached: callers must not mutate it."""
    return json.loads(read_text(*parts))


@cache
def load_yaml(*parts: str) -> Any:
    """Load a packaged YAML file. The result is cached: callers must not mutate it."""
    return yaml.safe_load(read_text(*parts))


def list_files(*parts: str, suffix: str = "") -> list[str]:
    return sorted(
        p.name for p in data_path(*parts).iterdir() if p.is_file() and p.name.endswith(suffix)
    )

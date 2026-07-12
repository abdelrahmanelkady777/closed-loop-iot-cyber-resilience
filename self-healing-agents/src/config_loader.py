#!/usr/bin/env python3
"""Load and minimally validate external self-healing JSON policy files."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def _config_directories() -> list[Path]:
    source_dir = Path(__file__).resolve().parent
    candidates: list[Path] = []
    configured = os.getenv("SELF_HEALING_CONFIG_DIR")
    if configured:
        candidates.append(Path(configured))
    candidates.extend(
        [
            source_dir.parent / "config",
            source_dir / "config",
            Path("/opt/self_healing/config"),
        ]
    )
    return candidates


def config_path(filename: str) -> Path:
    for directory in _config_directories():
        candidate = directory / filename
        if candidate.is_file():
            return candidate
    searched = ", ".join(str(path / filename) for path in _config_directories())
    raise FileNotFoundError(f"Configuration file {filename!r} not found; searched: {searched}")


def load_json_config(filename: str) -> dict[str, Any]:
    path = config_path(filename)
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def load_policy(section: str) -> dict[str, Any]:
    data = load_json_config("self_healing_policy.json")
    value = data.get(section)
    if not isinstance(value, dict):
        raise ValueError(f"Missing or invalid policy section: {section}")
    return value


def positive_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value

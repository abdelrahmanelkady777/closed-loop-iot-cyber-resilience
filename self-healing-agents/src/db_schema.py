#!/usr/bin/env python3
"""Locate and apply checked-in SQLite schemas for self-healing state."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def schema_path(filename: str) -> Path:
    """Resolve a schema in repository or flattened deployment layouts."""
    source_dir = Path(__file__).resolve().parent
    candidates = [
        source_dir.parent / "schema" / filename,
        source_dir / "schema" / filename,
        Path("/opt/self_healing/schema") / filename,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    searched = ", ".join(str(candidate) for candidate in candidates)
    raise FileNotFoundError(f"Schema {filename!r} not found; searched: {searched}")


def initialize_database(database_path: str, schema_filename: str) -> Path:
    """Create missing tables from a canonical schema and return its path."""
    resolved_schema = schema_path(schema_filename)
    database = Path(database_path)
    database.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(database) as connection:
        connection.executescript(resolved_schema.read_text(encoding="utf-8"))

    return resolved_schema

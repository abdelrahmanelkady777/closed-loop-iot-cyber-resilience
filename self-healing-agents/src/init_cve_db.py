#!/usr/bin/env python3
"""Initialize the shared CVE cache and action-log database."""

from db_schema import initialize_database

DB_PATH = "/opt/self_healing/cve_cache.db"


def main() -> int:
    """Apply the canonical schema to the configured runtime database."""
    resolved_schema = initialize_database(DB_PATH, "cve_cache.sql")
    print(f"CVE cache database initialized from {resolved_schema}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Scan Debian packages with debsecan and update the local CVE cache.

This scanner only discovers and records fixed Debian-package vulnerabilities.
It does not patch packages. Fix resolution and remediation decisions are owned
by ``fix_version_resolver.py`` and ``decision_engine.py`` respectively.
"""

from __future__ import annotations

import logging
import sqlite3
import subprocess
from collections.abc import Sequence
from datetime import datetime, timezone

from config_loader import load_policy, positive_int
from db_schema import initialize_database

DB_PATH = "/opt/self_healing/cve_cache.db"

_POLICY = load_policy("cve_scanner")
DEBIAN_SUITE = str(_POLICY["suite"])
ONLY_FIXED = bool(_POLICY["only_fixed"])
COMMAND_TIMEOUT = positive_int(
    _POLICY["command_timeout_seconds"],
    "cve_scanner.command_timeout_seconds",
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("cve_scanner")

try:
    from cve_cache_engine import get_or_fetch_cve
except ImportError as error:
    log.warning("CVE cache engine unavailable: %s", error)

    def get_or_fetch_cve(cve_id: str) -> tuple[str, float]:
        """Return a safe fallback when the optional cache engine is absent."""
        return "UNKNOWN", 0.0


def run_command(args: Sequence[str]) -> str:
    """Run a fixed argument vector without invoking a command shell."""
    try:
        result = subprocess.run(
            list(args),
            check=False,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
        )
    except FileNotFoundError:
        log.error("Required executable not found: %s", args[0])
        return ""
    except subprocess.TimeoutExpired:
        log.error(
            "Command timed out after %s seconds: %s",
            COMMAND_TIMEOUT,
            " ".join(args),
        )
        return ""
    except OSError as error:
        log.error("Unable to execute %s: %s", args[0], error)
        return ""

    stderr = result.stderr.strip()
    if result.returncode != 0:
        log.error(
            "Command failed with exit code %s: %s",
            result.returncode,
            stderr or "no stderr output",
        )
        return ""

    if stderr:
        log.warning("Command completed with stderr output: %s", stderr)

    return result.stdout


def scan_debsecan() -> list[tuple[str, str]]:
    """Return unique ``(package, CVE)`` pairs reported by debsecan."""
    command = ["debsecan", "--suite", DEBIAN_SUITE]
    if ONLY_FIXED:
        command.append("--only-fixed")

    log.info("Running Debsecan for Debian suite %s", DEBIAN_SUITE)
    output = run_command(command)
    if not output:
        log.warning("Debsecan returned no usable output")
        return []

    results: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue

        cve, package = parts[0], parts[1]
        if not cve.startswith("CVE-"):
            continue

        record = (package, cve)
        if record in seen:
            continue
        seen.add(record)
        results.append(record)

    return results


def ensure_database() -> None:
    """Initialize the shared cache from the canonical checked-in schema."""
    initialize_database(DB_PATH, "cve_cache.sql")


def store_or_update_cve(
    cve: str,
    package: str,
    severity: str,
    score: float,
) -> None:
    """Insert or replace one package-specific CVE cache record."""
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO cve_cache
                (cve_id, package, severity, score, last_checked)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                cve,
                package,
                severity,
                float(score),
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def main() -> int:
    """Run discovery and persist the resulting CVE/package records."""
    ensure_database()
    results = scan_debsecan()

    if not results:
        log.info("No fixed vulnerable-package entries were found")
        return 0

    log.info("Found %s vulnerable package entries", len(results))

    for package, cve in results:
        try:
            severity, score = get_or_fetch_cve(cve)
        except Exception as error:
            # Network/API/cache failures must not discard the local finding.
            log.warning("CVE lookup failed for %s: %s", cve, error)
            severity, score = "UNKNOWN", 0.0

        store_or_update_cve(cve, package, severity, score)
        log.info(
            "%s -> %s | severity=%s | score=%s",
            package,
            cve,
            severity,
            score,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
fix_version_resolver.py — Populate fix_version and is_latest in cve_cache using apt-cache policy.

For each unique package in the DB:
  - If a newer candidate exists in apt  → store as fix_version, set is_latest = 0
  - If already at latest version        → set is_latest = 1
  - If not found in apt                 → is_latest = NULL

is_latest values:
    0    = fix available, not yet installed
    1    = already at latest (no apt upgrade possible)
    NULL = package not found in apt repos

Usage:
    python3 /opt/self_healing/fix_version_resolver.py
"""

import sqlite3
import subprocess
from datetime import datetime, timezone

DB_PATH = "/opt/self_healing/cve_cache.db"


def get_apt_versions(package):
    """
    Run apt-cache policy <package> and return (installed, candidate) versions.
    Returns (None, None) if package not found or apt-cache fails.
    """
    try:
        result = subprocess.run(
            ["apt-cache", "policy", package],
            capture_output=True,
            text=True
        )
        output = result.stdout

        installed = None
        candidate = None

        for line in output.splitlines():
            line = line.strip()
            if line.startswith("Installed:"):
                installed = line.split(":", 1)[1].strip()
            elif line.startswith("Candidate:"):
                candidate = line.split(":", 1)[1].strip()

        return installed, candidate

    except Exception as e:
        print(f"[ERROR] apt-cache policy failed for {package}: {e}")
        return None, None


def resolve_fix_versions():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Ensure is_latest column exists
    try:
        cur.execute("ALTER TABLE cve_cache ADD COLUMN is_latest INTEGER DEFAULT NULL")
        conn.commit()
        print("Added 'is_latest' column to cve_cache.\n")
    except sqlite3.OperationalError:
        pass  # Column already exists

    # Get all unique packages
    cur.execute("SELECT DISTINCT package FROM cve_cache")
    packages = [row[0] for row in cur.fetchall() if row[0]]

    if not packages:
        print("No packages found in DB.")
        conn.close()
        return

    print(f"Resolving apt status for {len(packages)} packages...\n")

    resolved = 0
    not_found = 0
    already_latest = 0

    for package in packages:
        installed, candidate = get_apt_versions(package)

        if not candidate or candidate == "(none)":
            print(f"  [{package}] not found in apt")
            cur.execute("""
                UPDATE cve_cache SET is_latest = NULL WHERE package = ?
            """, (package,))
            not_found += 1
            continue

        if installed == candidate:
            print(f"  [{package}] already at latest: {installed}")
            cur.execute("""
                UPDATE cve_cache SET is_latest = 1 WHERE package = ?
            """, (package,))
            already_latest += 1
            continue

        # Candidate is newer — fix is available
        print(f"  [{package}] installed={installed} → fix={candidate}")
        cur.execute("""
            UPDATE cve_cache
            SET fix_version = ?, is_latest = 0
            WHERE package = ?
        """, (candidate, package))
        resolved += 1

    conn.commit()
    conn.close()

    print(f"\nDone.")
    print(f"  Fix available    : {resolved}")
    print(f"  Already latest   : {already_latest}")
    print(f"  Not found in apt : {not_found}")


if __name__ == "__main__":
    resolve_fix_versions()

#!/usr/bin/env python3
"""Resolve CVE severity/CVSS data through the local cache and NVD API."""

from __future__ import annotations

import logging
import sqlite3

import requests

from config_loader import load_policy, positive_int

DB_PATH = "/opt/self_healing/cve_cache.db"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_PACKAGE = "__nvd__"

_POLICY = load_policy("cve_scanner")
NVD_TIMEOUT = positive_int(
    _POLICY["nvd_timeout_seconds"],
    "cve_scanner.nvd_timeout_seconds",
)

log = logging.getLogger("cve_cache")


def get_cached_cve(cve_id: str) -> tuple[str, float] | None:
    """Return cached severity and score for a CVE, if available."""
    with sqlite3.connect(DB_PATH) as connection:
        row = connection.execute(
            """
            SELECT severity, score
            FROM cve_cache
            WHERE cve_id = ?
            ORDER BY CASE WHEN package = ? THEN 0 ELSE 1 END
            LIMIT 1
            """,
            (cve_id, CACHE_PACKAGE),
        ).fetchone()

    if row is None:
        return None
    return str(row[0]), float(row[1])


def store_cve(cve_id: str, severity: str, score: float) -> None:
    """Store NVD-level metadata using a non-package cache sentinel."""
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO cve_cache
                (cve_id, package, severity, score, last_checked)
            VALUES (?, ?, ?, ?, datetime('now'))
            """,
            (cve_id, CACHE_PACKAGE, severity, float(score)),
        )


def fetch_from_nvd(cve_id: str) -> tuple[str, float]:
    """Fetch CVSS v3.1/v3.0 metadata from NVD with a bounded timeout."""
    try:
        response = requests.get(
            NVD_API,
            params={"cveId": cve_id},
            timeout=NVD_TIMEOUT,
        )
        response.raise_for_status()
        data = response.json()

        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            log.warning("NVD returned no data for %s", cve_id)
            return "UNKNOWN", 0.0

        metrics = vulnerabilities[0]["cve"].get("metrics", {})
        if metrics.get("cvssMetricV31"):
            cvss = metrics["cvssMetricV31"][0]["cvssData"]
        elif metrics.get("cvssMetricV30"):
            cvss = metrics["cvssMetricV30"][0]["cvssData"]
        else:
            return "UNKNOWN", 0.0

        return str(cvss["baseSeverity"]), float(cvss["baseScore"])
    except requests.RequestException as error:
        log.warning("NVD request failed for %s: %s", cve_id, error)
    except (KeyError, IndexError, TypeError, ValueError) as error:
        log.warning("NVD response parsing failed for %s: %s", cve_id, error)

    return "UNKNOWN", 0.0


def get_or_fetch_cve(cve_id: str) -> tuple[str, float]:
    """Return cached metadata or fetch and cache it from NVD."""
    cached = get_cached_cve(cve_id)
    if cached is not None:
        log.debug("CVE found in cache: %s", cve_id)
        return cached

    log.info("CVE not in cache; querying NVD: %s", cve_id)
    severity, score = fetch_from_nvd(cve_id)
    store_cve(cve_id, severity, score)
    return severity, score

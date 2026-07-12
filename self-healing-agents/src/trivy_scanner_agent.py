import subprocess
import json
import sqlite3
import os
from datetime import datetime, timezone

from config_loader import load_policy, positive_int

REPORT_PATH = "/opt/self_healing/trivy_report.json"
DB_PATH = "/opt/self_healing/cve_cache.db"
_POLICY = load_policy("trivy_scanner")
MIN_YEAR = positive_int(_POLICY["minimum_cve_year"], "trivy_scanner.minimum_cve_year")
VALID_SEVERITIES = [str(value).upper() for value in _POLICY["valid_severities"]]
REQUIRE_NONZERO_CVSS = bool(_POLICY["require_nonzero_cvss"])

def run_trivy_scan():
    print("=== Trivy Deep Scanner Agent ===\n")
    cmd = [
        "trivy",
        "filesystem",
        "/",
        "--scanners",
        "vuln",
        "--skip-db-update",
        "--format",
        "json",
        "-o",
        REPORT_PATH
    ]
    subprocess.run(cmd)

def extract_score(cvss):
    if not cvss:
        return 0
    for source in cvss.values():
        if isinstance(source, dict):
            score = source.get("V3Score") or source.get("V2Score")
            if score:
                return score
    return 0

def store_cve(cve, package, severity, score, fix_version=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT OR REPLACE INTO cve_cache
        (cve_id, package, severity, score, fix_version, last_checked)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        cve,
        package,
        severity,
        float(score),
        fix_version,
        datetime.now(timezone.utc).isoformat()
    ))
    conn.commit()
    conn.close()

def parse_trivy_report():
    with open(REPORT_PATH) as f:
        data = json.load(f)

    results = data.get("Results", [])
    seen = set()

    for result in results:
        vulns = result.get("Vulnerabilities")
        if not vulns:
            continue

        for vuln in vulns:
            cve = vuln.get("VulnerabilityID")
            if not cve or not cve.startswith("CVE-"):
                continue

            try:
                year = int(cve.split("-")[1])
            except:
                continue

            if year < MIN_YEAR:
                continue

            severity = vuln.get("Severity", "UNKNOWN")
            if severity not in VALID_SEVERITIES:
                continue

            package = vuln.get("PkgName", "unknown")
            fix_version = vuln.get("FixedVersion") or None
            cvss = vuln.get("CVSS")
            score = extract_score(cvss)

            if REQUIRE_NONZERO_CVSS and score == 0:
                continue

            key = f"{cve}|{package}"
            if key in seen:
                continue
            seen.add(key)

            store_cve(cve, package, severity, score, fix_version)
            print(f"{package} → {cve} | {severity} | score={score} | fix={fix_version}")

def main():
    run_trivy_scan()
    parse_trivy_report()

if __name__ == "__main__":
    main()

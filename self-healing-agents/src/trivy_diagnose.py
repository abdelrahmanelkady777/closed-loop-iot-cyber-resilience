#!/usr/bin/env python3
# /opt/self_healing/trivy_diagnose.py
import json
import os
from collections import Counter
from datetime import datetime

from config_loader import load_policy, positive_int

REPORT_PATH = "/opt/self_healing/trivy_report.json"
_POLICY = load_policy("trivy_scanner")
MIN_YEAR = positive_int(_POLICY["minimum_cve_year"], "trivy_scanner.minimum_cve_year")
VALID_SEVERITIES = {str(value).upper() for value in _POLICY["valid_severities"]}

def extract_score(cvss):
    if not cvss:
        return 0.0
    if isinstance(cvss, dict):
        for val in cvss.values():
            if isinstance(val, dict):
                for key in ("V3Score", "v3Score", "v3_score", "score"):
                    try:
                        v = val.get(key)
                        if v:
                            return float(v)
                    except Exception:
                        pass
    if isinstance(cvss, list):
        for item in cvss:
            if isinstance(item, dict):
                for key in ("V3Score", "v3Score", "v3_score", "score"):
                    try:
                        v = item.get(key)
                        if v:
                            return float(v)
                    except Exception:
                        pass
    return 0.0

if not os.path.exists(REPORT_PATH):
    print("Trivy JSON report not found at", REPORT_PATH)
    print("Run the scanner first: python3 /opt/self_healing/trivy_scanner_agent.py")
    raise SystemExit(1)

with open(REPORT_PATH, "r") as fh:
    try:
        data = json.load(fh)
    except json.JSONDecodeError as e:
        print("Failed to parse JSON:", e)
        raise SystemExit(1)

results = data.get("Results", [])
total_results = len(results)
total_vulns = 0
counters = Counter()
examples = {
    "no_cve": [],
    "bad_year": [],
    "bad_severity": [],
    "no_fix": [],
    "zero_score": [],
    "passes": []
}

for result in results:
    vulns = result.get("Vulnerabilities") or []
    for vuln in vulns:
        total_vulns += 1
        cve = vuln.get("VulnerabilityID")
        if not cve or not isinstance(cve, str) or not cve.startswith("CVE-"):
            counters["no_cve"] += 1
            if len(examples["no_cve"]) < 5:
                examples["no_cve"].append(vuln)
            continue

        # year
        try:
            year = int(cve.split("-")[1])
        except Exception:
            year = None

        if (year is None) or (year < MIN_YEAR):
            counters["bad_year"] += 1
            if len(examples["bad_year"]) < 5:
                examples["bad_year"].append(vuln)
            continue

        severity = vuln.get("Severity", "UNKNOWN")
        if severity not in VALID_SEVERITIES:
            counters["bad_severity"] += 1
            if len(examples["bad_severity"]) < 5:
                examples["bad_severity"].append(vuln)
            continue

        fixed_version = vuln.get("FixedVersion")
        if not fixed_version:
            counters["no_fix"] += 1
            if len(examples["no_fix"]) < 5:
                examples["no_fix"].append(vuln)
            # we still continue checking score to report it separately

        score = extract_score(vuln.get("CVSS"))
        if not score:
            counters["zero_score"] += 1
            if len(examples["zero_score"]) < 5:
                examples["zero_score"].append(vuln)

        # will it pass all filters (strict mode)?
        passes = (year is not None and year >= MIN_YEAR and
                  severity in VALID_SEVERITIES and
                  fixed_version and score and score > 0)
        if passes:
            counters["passes"] += 1
            if len(examples["passes"]) < 10:
                examples["passes"].append(vuln)

print("Trivy report diagnostics")
print("-------------------------")
print("Total 'Results' blocks:", total_results)
print("Total vulnerabilities scanned:", total_vulns)
print()
print("Counts by exclusion reason (strict filters: severity in MEDIUM/HIGH/CRITICAL, year >= {}, FixedVersion exists, score>0):".format(MIN_YEAR))
for k in ("no_cve","bad_year","bad_severity","no_fix","zero_score","passes"):
    print(f"  {k:10s}: {counters.get(k,0)}")
print()

def show_examples(label):
    if not examples[label]:
        print(f"No examples for {label}")
        return
    print(f"Examples for '{label}' (up to 5):")
    for v in examples[label]:
        cve = v.get("VulnerabilityID")
        pkg = v.get("PkgName") or v.get("PackageName")
        sev = v.get("Severity")
        fixed = v.get("FixedVersion")
        score = extract_score(v.get("CVSS"))
        print(f"  pkg={pkg} cve={cve} sev={sev} fix={fixed} score={score}")
    print()

# Show small set of examples to inspect why they were excluded
show_examples("no_cve")
show_examples("bad_year")
show_examples("bad_severity")
show_examples("no_fix")
show_examples("zero_score")
show_examples("passes")

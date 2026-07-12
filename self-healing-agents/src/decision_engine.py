#!/usr/bin/env python3
"""
decision_engine.py — CVE Remediation Decision Engine
Part of the IoT Self-Healing Security System.

Reads CVE entries from cve_cache.db and applies policy rules to determine
and execute the correct action for each vulnerability.

Scenarios handled:
    A — Fix available (is_latest=0, fix_version set) → dry-run → patch → verify → rollback if broken
    B — No fix available (is_latest=1) → block port if service, alert, escalate
    D — Library CVE → resolve rdepends, flag affected services, do not act on library directly
    F — Post-upgrade CVE detected → re-evaluate as fresh entry
    H — Repeated failure → escalate after 3 attempts, stop retrying

Usage:
    python3 /opt/self_healing/decision_engine.py --dry-run
    python3 /opt/self_healing/decision_engine.py --once
    python3 /opt/self_healing/decision_engine.py --loop
    python3 /opt/self_healing/decision_engine.py --loop --interval 3600
"""

import sqlite3
import subprocess
import logging
import json
import argparse
import time
import os
import sys
from datetime import datetime, timezone, timedelta

from config_loader import load_policy, positive_int

# ─────────────────────────────────────────────────────────────────────────────
# CONFIG

DB_PATH          = "/opt/self_healing/cve_cache.db"
LOG_PATH         = "/var/log/self_healing/decisions.log"
ENGINE_LOG_PATH  = "/var/log/self_healing/engine.log"

_POLICY = load_policy("decision_engine")
MAX_ATTEMPTS = positive_int(_POLICY["max_attempts"], "decision_engine.max_attempts")
LOOP_INTERVAL = positive_int(
    _POLICY["loop_interval_seconds"], "decision_engine.loop_interval_seconds"
)
STALE_HOURS = positive_int(_POLICY["stale_hours"], "decision_engine.stale_hours")
PROCESSED_SEVERITIES = tuple(str(value).upper() for value in _POLICY["processed_severities"])

# ─────────────────────────────────────────────────────────────────────────────
# IMPORTS — local modules

sys.path.insert(0, "/opt/self_healing")

try:
    from service_port_map import SERVICE_PORT_MAP, UNTOUCHABLE_PACKAGES, KERNEL_PACKAGES, LIBRARY_PACKAGES
except ImportError:
    print("[FATAL] service_port_map.py not found in /opt/self_healing/")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────────────────
# LOGGING SETUP

os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
os.makedirs(os.path.dirname(ENGINE_LOG_PATH), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(ENGINE_LOG_PATH),
        logging.StreamHandler(sys.stdout)
    ]
)
log = logging.getLogger("decision_engine")

# ─────────────────────────────────────────────────────────────────────────────
# DATABASE

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_action_log():
    """Create action_log table if it does not exist."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS action_log (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id           TEXT,
            package          TEXT,
            severity         TEXT,
            action_taken     TEXT,
            result           TEXT,
            attempt_count    INTEGER DEFAULT 1,
            previous_version TEXT,
            reason           TEXT,
            timestamp        TEXT
        )
    """)
    conn.commit()
    conn.close()


def log_action(cve_id, package, severity, action_taken, result, reason,
               previous_version=None, attempt_count=1):
    """Write a decision record to action_log and to the structured JSON log."""
    conn = get_db()
    cur = conn.cursor()

    # Check if a record exists already
    cur.execute("""
        SELECT id, attempt_count FROM action_log
        WHERE cve_id = ? AND package = ?
        ORDER BY timestamp DESC LIMIT 1
    """, (cve_id, package))
    existing = cur.fetchone()

    ts = datetime.now(timezone.utc).isoformat()

    if existing and result == "failed":
        # Update attempt count on failure
        cur.execute("""
            UPDATE action_log SET attempt_count = ?, result = ?, timestamp = ?
            WHERE id = ?
        """, (existing["attempt_count"] + 1, result, ts, existing["id"]))
    else:
        cur.execute("""
            INSERT INTO action_log
            (cve_id, package, severity, action_taken, result, attempt_count,
             previous_version, reason, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (cve_id, package, severity, action_taken, result, attempt_count,
              previous_version, reason, ts))

    conn.commit()
    conn.close()

    # Also write structured JSON alert for ELK
    alert = {
        "timestamp": ts,
        "cve_id": cve_id,
        "package": package,
        "severity": severity,
        "action": action_taken,
        "result": result,
        "reason": reason
    }
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps(alert) + "\n")


def get_attempt_count(cve_id, package):
    """Return how many times this (cve_id, package) has been attempted."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT attempt_count FROM action_log
        WHERE cve_id = ? AND package = ?
        ORDER BY timestamp DESC LIMIT 1
    """, (cve_id, package))
    row = cur.fetchone()
    conn.close()
    return row["attempt_count"] if row else 0


def already_succeeded(cve_id, package):
    """Return True if this (cve_id, package) was already successfully patched."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT id FROM action_log
        WHERE cve_id = ? AND package = ? AND result = 'success'
        LIMIT 1
    """, (cve_id, package))
    row = cur.fetchone()
    conn.close()
    return row is not None


def is_escalated(cve_id, package):
    """Return True if this entry has been escalated (stop retrying)."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT id FROM action_log
        WHERE cve_id = ? AND package = ? AND result = 'escalated'
        LIMIT 1
    """, (cve_id, package))
    row = cur.fetchone()
    conn.close()
    return row is not None


def fetch_cve_entries():
    """
    Fetch all CVE entries from cve_cache that are worth processing.
    Groups by package and returns highest severity CVE per package group.
    Excludes kernel packages and stale entries.
    """
    conn = get_db()
    cur = conn.cursor()

    cutoff = (datetime.now(timezone.utc) - timedelta(hours=STALE_HOURS)).isoformat()

    severity_placeholders = ",".join("?" for _ in PROCESSED_SEVERITIES)
    cur.execute(f"""
        SELECT cve_id, package, severity, score, fix_version, is_latest, last_checked
        FROM cve_cache
        WHERE severity IN ({severity_placeholders})
          AND last_checked >= ?
          AND package IS NOT NULL
          AND package != ''
        ORDER BY
            CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 ELSE 3 END,
            score DESC
    """, (*PROCESSED_SEVERITIES, cutoff))

    rows = cur.fetchall()
    conn.close()
    return rows

# ─────────────────────────────────────────────────────────────────────────────
# SYSTEM HELPERS

def run_cmd(cmd, dry_run=False):
    """Run a shell command. Returns (returncode, stdout, stderr)."""
    if dry_run:
        log.info(f"[DRY-RUN] Would execute: {' '.join(cmd)}")
        return 0, "", ""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except Exception as e:
        return 1, "", str(e)


def get_installed_version(package):
    """Return currently installed version of a package via dpkg."""
    rc, out, _ = run_cmd(["dpkg-query", "-W", "-f=${Version}", package], dry_run=False)
    return out.strip() if rc == 0 and out else None


def service_is_active(service_name):
    """Check if a systemd service is currently active."""
    rc, out, _ = run_cmd(["systemctl", "is-active", service_name], dry_run=False)
    return out.strip() == "active"


def get_rdepends(package):
    """Return list of packages that depend on the given library package."""
    try:
        result = subprocess.run(
            ["apt-cache", "rdepends", "--installed", package],
            capture_output=True, text=True
        )
        lines = result.stdout.splitlines()
        deps = []
        for line in lines:
            line = line.strip()
            if line and not line.startswith("Reverse") and not line == package:
                deps.append(line.lstrip("|").strip())
        return [d for d in deps if d]
    except Exception:
        return []


def iptables_block_port(port, protocol, dry_run=False):
    """Block inbound traffic on a specific port using iptables."""
    cmd = ["iptables", "-A", "INPUT", "-p", protocol,
           "--dport", str(port), "-j", "DROP"]
    rc, _, err = run_cmd(cmd, dry_run=dry_run)
    return rc == 0, err


def iptables_unblock_port(port, protocol, dry_run=False):
    """Remove iptables block rule for a port (for manual recovery)."""
    cmd = ["iptables", "-D", "INPUT", "-p", protocol,
           "--dport", str(port), "-j", "DROP"]
    rc, _, err = run_cmd(cmd, dry_run=dry_run)
    return rc == 0, err


def apt_dry_run(package, fix_version):
    """Run apt-get install --dry-run for a specific package version."""
    cmd = ["apt-get", "install", "--dry-run", "-y", f"{package}={fix_version}"]
    rc, out, err = run_cmd(cmd, dry_run=False)
    return rc == 0, out, err


def apt_install(package, fix_version, dry_run=False):
    """Run actual apt-get install for a specific package version."""
    cmd = ["apt-get", "install", "-y", f"{package}={fix_version}"]
    rc, out, err = run_cmd(cmd, dry_run=dry_run)
    return rc == 0, err


def apt_install_version(package, version, dry_run=False):
    """Install a specific version — used for rollback."""
    cmd = ["apt-get", "install", "-y", f"{package}={version}"]
    rc, out, err = run_cmd(cmd, dry_run=dry_run)
    return rc == 0, err

# ─────────────────────────────────────────────────────────────────────────────
# SCENARIO HANDLERS

def handle_scenario_a(entry, dry_run):
    """
    Scenario A — Fix available.
    dry-run → patch → verify service → rollback if broken.
    """
    cve_id   = entry["cve_id"]
    package  = entry["package"]
    severity = entry["severity"]
    fix_ver  = entry["fix_version"]

    log.info(f"[SCENARIO A] {package} | {cve_id} | {severity} | fix={fix_ver}")

    # Store current version for rollback
    prev_version = get_installed_version(package)
    log.info(f"  Current version: {prev_version}")

    # Step 1 — dry-run check
    log.info(f"  Running apt dry-run for {package}={fix_ver}...")
    dry_ok, dry_out, dry_err = apt_dry_run(package, fix_ver)

    if not dry_ok:
        log.warning(f"  Dry-run failed for {package}={fix_ver}: {dry_err}")
        log_action(cve_id, package, severity,
                   action_taken=f"apt dry-run {package}={fix_ver}",
                   result="failed",
                   reason=f"Dry-run failed: {dry_err}",
                   previous_version=prev_version)
        return

    log.info(f"  Dry-run clean. Proceeding with install.")

    # Step 2 — actual install
    install_ok, install_err = apt_install(package, fix_ver, dry_run=dry_run)

    if not install_ok:
        log.warning(f"  Install failed for {package}={fix_ver}: {install_err}")
        log_action(cve_id, package, severity,
                   action_taken=f"apt install {package}={fix_ver}",
                   result="failed",
                   reason=f"Install failed: {install_err}",
                   previous_version=prev_version)
        return

    log.info(f"  Install succeeded.")

    # Step 3 — verify service if applicable
    svc_info = SERVICE_PORT_MAP.get(package)
    if svc_info and svc_info.get("service"):
        svc_name = svc_info["service"]
        log.info(f"  Verifying service {svc_name} is still active...")
        if not service_is_active(svc_name):
            log.warning(f"  Service {svc_name} is down after upgrade. Rolling back to {prev_version}.")
            rollback_ok, _ = apt_install_version(package, prev_version, dry_run=dry_run)
            result = "rolled_back" if rollback_ok else "rollback_failed"
            log_action(cve_id, package, severity,
                       action_taken=f"apt install {package}={fix_ver} + rollback",
                       result=result,
                       reason=f"Service {svc_name} failed after upgrade. Rolled back to {prev_version}.",
                       previous_version=prev_version)
            return
        log.info(f"  Service {svc_name} is active. Upgrade confirmed.")

    log_action(cve_id, package, severity,
               action_taken=f"apt install {package}={fix_ver}",
               result="success" if not dry_run else "dry_run_only",
               reason=f"Fix version {fix_ver} applied successfully.",
               previous_version=prev_version)


def handle_scenario_b(entry, dry_run):
    """
    Scenario B — No fix available (is_latest=1).
    Block port if service, log and alert, flag for manual review.
    """
    cve_id   = entry["cve_id"]
    package  = entry["package"]
    severity = entry["severity"]

    log.info(f"[SCENARIO B] {package} | {cve_id} | {severity} | no fix available")

    svc_info = SERVICE_PORT_MAP.get(package)

    if svc_info and svc_info.get("port"):
        port     = svc_info["port"]
        protocol = svc_info["protocol"]
        log.info(f"  {package} is a service on port {port}/{protocol}. Blocking port.")
        ok, err = iptables_block_port(port, protocol, dry_run=dry_run)
        if ok:
            log.info(f"  Port {port}/{protocol} blocked successfully.")
            log_action(cve_id, package, severity,
                       action_taken=f"iptables block port {port}/{protocol}",
                       result="success" if not dry_run else "dry_run_only",
                       reason=f"No fix available (is_latest=1). Port blocked as containment.")
        else:
            log.warning(f"  Failed to block port {port}: {err}")
            log_action(cve_id, package, severity,
                       action_taken=f"iptables block port {port}/{protocol}",
                       result="failed",
                       reason=f"iptables error: {err}")
    else:
        log.info(f"  {package} is not a known service. Logging and alerting only.")
        log_action(cve_id, package, severity,
                   action_taken="alert_only",
                   result="escalated",
                   reason="No fix available, no associated service port. Manual review required.")


def handle_scenario_d(entry, dry_run):
    """
    Scenario D — Library CVE.
    Resolve rdepends, flag affected services, do not act on library directly.
    """
    cve_id   = entry["cve_id"]
    package  = entry["package"]
    severity = entry["severity"]

    log.info(f"[SCENARIO D] {package} | {cve_id} | {severity} | library CVE")

    deps = get_rdepends(package)
    service_deps = [d for d in deps if d in SERVICE_PORT_MAP]

    if service_deps:
        reason = (f"Library {package} is depended on by services: {', '.join(service_deps)}. "
                  f"These services may be indirectly affected. Manual review recommended.")
        log.info(f"  Affected services: {service_deps}")
    else:
        reason = f"Library {package} has no installed service dependents. Monitor only."
        log.info(f"  No service dependents found.")

    log_action(cve_id, package, severity,
               action_taken="library_flag",
               result="flagged",
               reason=reason)


def handle_scenario_h_check(cve_id, package, severity):
    """
    Scenario H — Check if this entry has exceeded max attempts.
    Returns True if escalated (should skip), False if still retryable.
    """
    if is_escalated(cve_id, package):
        log.info(f"  [{package} | {cve_id}] Already escalated. Skipping.")
        return True

    attempts = get_attempt_count(cve_id, package)
    if attempts >= MAX_ATTEMPTS:
        log.warning(f"  [{package} | {cve_id}] Exceeded {MAX_ATTEMPTS} attempts. Escalating.")
        log_action(cve_id, package, severity,
                   action_taken="escalated",
                   result="escalated",
                   reason=f"Exceeded {MAX_ATTEMPTS} failed attempts. Manual intervention required.",
                   attempt_count=attempts)
        return True

    return False


def handle_scenario_f(entry):
    """
    Scenario F — Detect if a CVE appeared after the package was last upgraded.
    Returns True if this is a post-upgrade CVE (treat as fresh).
    """
    package      = entry["package"]
    last_checked = entry["last_checked"]

    # Get the install date of the package from dpkg log
    try:
        result = subprocess.run(
            ["grep", f"install {package}", "/var/log/dpkg.log"],
            capture_output=True, text=True
        )
        lines = result.stdout.strip().splitlines()
        if lines:
            last_install_str = lines[-1].split()[0] + " " + lines[-1].split()[1]
            last_install = datetime.strptime(last_install_str, "%Y-%m-%d %H:%M:%S")
            last_install = last_install.replace(tzinfo=timezone.utc)
            cve_time = datetime.fromisoformat(last_checked)
            if cve_time > last_install:
                log.info(f"  [SCENARIO F] Post-upgrade CVE detected for {package}. Treating as fresh.")
                return True
    except Exception:
        pass

    return False

# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENGINE LOOP

def run_engine(dry_run=False):
    log.info("=" * 60)
    log.info(f"Decision Engine run started | dry_run={dry_run}")
    log.info("=" * 60)

    ensure_action_log()
    entries = fetch_cve_entries()

    if not entries:
        log.info("No actionable CVE entries found in DB.")
        return

    log.info(f"Found {len(entries)} CVE entries to process.")

    # Track processed packages to avoid duplicate actions (Scenario E)
    processed_packages = {}

    for entry in entries:
        cve_id   = entry["cve_id"]
        package  = entry["package"]
        severity = entry["severity"]
        is_latest = entry["is_latest"]
        fix_version = entry["fix_version"]

        log.info(f"\nProcessing: {package} | {cve_id} | {severity} | score={entry['score']}")

        # Skip kernel packages entirely
        if package in KERNEL_PACKAGES:
            log.info(f"  Skipping kernel package: {package}")
            continue

        # Skip untouchable core libraries — log only
        if package in UNTOUCHABLE_PACKAGES:
            log.info(f"  Untouchable package: {package}. Logging only.")
            log_action(cve_id, package, severity,
                       action_taken="log_only",
                       result="skipped",
                       reason="Core system library. Automated action unsafe. Manual review required.")
            continue

        # Scenario H check — skip if escalated or too many failures
        if handle_scenario_h_check(cve_id, package, severity):
            continue

        # Skip if already successfully patched
        if already_succeeded(cve_id, package):
            log.info(f"  Already patched successfully. Skipping.")
            continue

        # Deduplicate by package — only act on highest severity CVE per package
        if package in processed_packages:
            log.info(f"  Package {package} already processed this run (via {processed_packages[package]}). Skipping.")
            continue
        processed_packages[package] = cve_id

        # Scenario F — check for post-upgrade CVE
        handle_scenario_f(entry)

        # Route to correct scenario handler
        if package in LIBRARY_PACKAGES:
            # Scenario D — library CVE
            handle_scenario_d(entry, dry_run)

        elif is_latest == 0 and fix_version:
            # Scenario A — fix available
            handle_scenario_a(entry, dry_run)

        else:
            # Scenario B — no fix available
            handle_scenario_b(entry, dry_run)

    log.info("\nDecision Engine run complete.")
    log.info("=" * 60)


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT

def main():
    parser = argparse.ArgumentParser(description="CVE Decision Engine")
    parser.add_argument("--dry-run", action="store_true",
                        help="Decide and log but execute no system changes")
    parser.add_argument("--once", action="store_true",
                        help="Run once and exit")
    parser.add_argument("--loop", action="store_true",
                        help="Run continuously on an interval")
    parser.add_argument("--interval", type=int, default=LOOP_INTERVAL,
                        help=f"Seconds between loop runs (default: {LOOP_INTERVAL})")
    args = parser.parse_args()

    if args.loop:
        log.info(f"Starting in loop mode. Interval: {args.interval}s")
        while True:
            try:
                run_engine(dry_run=args.dry_run)
            except Exception as e:
                log.error(f"Engine run failed: {e}")
            log.info(f"Sleeping {args.interval}s until next run...")
            time.sleep(args.interval)
    else:
        run_engine(dry_run=args.dry_run)


if __name__ == "__main__":
    main()

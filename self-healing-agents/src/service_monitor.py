#!/usr/bin/env python3
"""
service_monitor.py — Service Integrity Monitor
Part of the IoT Self-Healing Security System — Static Self-Healing Layer.

Monitors critical services and automatically restarts them if they go down.
After MAX_ATTEMPTS failed restarts, blocks the service port via iptables and escalates.

Usage:
    python3 /opt/self_healing/service_monitor.py --check           # Single pass
    python3 /opt/self_healing/service_monitor.py --loop            # Continuous monitoring
    python3 /opt/self_healing/service_monitor.py --loop --interval 60
    python3 /opt/self_healing/service_monitor.py --status          # Show all service states

Cron (every 5 minutes as fallback):
    */5 * * * * /usr/bin/python3 /opt/self_healing/service_monitor.py --check >> /var/log/self_healing/service_monitor.log 2>&1
"""

import os
import sys
import json
import sqlite3
import logging
import argparse
import subprocess
import time
from datetime import datetime, timezone

from config_loader import load_policy, positive_int

# ─────────────────────────────────────────────────────────────────────────────
# CONFIG

DB_PATH           = "/opt/self_healing/cve_cache.db"
SERVICE_LOG       = "/var/log/self_healing/service_monitor.log"
SERVICE_EVENTS_LOG= "/var/log/self_healing/service_events.log"

_POLICY = load_policy("service_monitor")
MAX_ATTEMPTS = positive_int(_POLICY["max_attempts"], "service_monitor.max_attempts")
RESTART_WAIT_SEC = positive_int(
    _POLICY["restart_wait_seconds"], "service_monitor.restart_wait_seconds"
)
LOOP_INTERVAL = positive_int(
    _POLICY["loop_interval_seconds"], "service_monitor.loop_interval_seconds"
)

# ─────────────────────────────────────────────────────────────────────────────
# MONITORED SERVICES
# Format: service_name → { port, protocol, description }
# port/protocol used for iptables block after MAX_ATTEMPTS failures

MONITORED_SERVICES = _POLICY["services"]

# ─────────────────────────────────────────────────────────────────────────────
# LOGGING SETUP

os.makedirs(os.path.dirname(SERVICE_LOG), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(SERVICE_LOG),
        logging.StreamHandler(sys.stdout)
    ]
)
log = logging.getLogger("service_monitor")

# ─────────────────────────────────────────────────────────────────────────────
# DATABASE

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_action_log():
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


def log_to_action_log(service, action_taken, result, reason, attempt_count=1):
    conn = get_db()
    cur = conn.cursor()
    ts = datetime.now(timezone.utc).isoformat()

    # Check if entry exists for this service
    cur.execute("""
        SELECT id, attempt_count FROM action_log
        WHERE cve_id = 'SERVICE' AND package = ?
        ORDER BY timestamp DESC LIMIT 1
    """, (service,))
    existing = cur.fetchone()

    if existing and result == "failed":
        cur.execute("""
            UPDATE action_log
            SET attempt_count = ?, result = ?, action_taken = ?, reason = ?, timestamp = ?
            WHERE id = ?
        """, (existing["attempt_count"] + 1, result, action_taken, reason, ts, existing["id"]))
    else:
        cur.execute("""
            INSERT INTO action_log
            (cve_id, package, severity, action_taken, result, attempt_count, reason, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, ("SERVICE", service, "HIGH", action_taken, result, attempt_count, reason, ts))

    conn.commit()
    conn.close()


def get_attempt_count(service):
    """Return how many consecutive failed restarts this service has had."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT attempt_count, result FROM action_log
        WHERE cve_id = 'SERVICE' AND package = ?
        ORDER BY timestamp DESC LIMIT 1
    """, (service,))
    row = cur.fetchone()
    conn.close()

    if row and row["result"] in ("failed", "escalated"):
        return row["attempt_count"]
    return 0


def is_escalated(service):
    """Return True if this service has already been escalated."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT id FROM action_log
        WHERE cve_id = 'SERVICE' AND package = ? AND result = 'escalated'
        ORDER BY timestamp DESC LIMIT 1
    """, (service,))
    row = cur.fetchone()
    conn.close()
    return row is not None


def clear_escalation(service):
    """Clear escalation status when a service successfully recovers."""
    conn = get_db()
    cur = conn.cursor()
    ts = datetime.now(timezone.utc).isoformat()
    cur.execute("""
        INSERT INTO action_log
        (cve_id, package, severity, action_taken, result, attempt_count, reason, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, ("SERVICE", service, "HIGH", "service_recovered",
          "success", 0, "Service recovered after previous escalation.", ts))
    conn.commit()
    conn.close()


def write_event_log(event: dict):
    """Write structured JSON event to service_events.log for ELK pickup."""
    with open(SERVICE_EVENTS_LOG, "a") as f:
        f.write(json.dumps(event) + "\n")

# ─────────────────────────────────────────────────────────────────────────────
# SERVICE CONTROL

def is_service_active(service):
    """Check if a service is currently active via service status."""
    try:
        result = subprocess.run(
            ["service", service, "status"],
            capture_output=True, text=True
        )
        # service status returns 0 if running
        return result.returncode == 0
    except Exception:
        return False


def restart_service(service):
    """Attempt to restart a service. Returns (success, error_message)."""
    try:
        result = subprocess.run(
            ["service", service, "restart"],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            return True, ""
        return False, result.stderr.strip()
    except Exception as e:
        return False, str(e)


def block_port(port, protocol):
    """Block inbound traffic on a port via iptables."""
    try:
        result = subprocess.run(
            ["iptables", "-A", "INPUT", "-p", protocol,
             "--dport", str(port), "-j", "DROP"],
            capture_output=True, text=True
        )
        return result.returncode == 0, result.stderr.strip()
    except Exception as e:
        return False, str(e)

# ─────────────────────────────────────────────────────────────────────────────
# CORE: HANDLE DOWNED SERVICE

def handle_down_service(service, config):
    """
    Full response pipeline for a service that is down:
    1. Attempt restart up to MAX_ATTEMPTS times
    2. After MAX_ATTEMPTS failures → block port + escalate
    """
    ts        = datetime.now(timezone.utc).isoformat()
    port      = config["port"]
    protocol  = config["protocol"]
    attempts  = get_attempt_count(service)

    log.warning(f"\n  !! SERVICE DOWN: {service} | Previous failed attempts: {attempts}")

    # Already escalated — don't keep trying
    if is_escalated(service):
        log.warning(f"  [{service}] Already escalated. Skipping until manual recovery.")
        return

    # Already at max attempts — escalate now
    if attempts >= MAX_ATTEMPTS:
        log.warning(f"  [{service}] Reached MAX_ATTEMPTS ({MAX_ATTEMPTS}). Escalating.")
        _escalate(service, config, attempts)
        return

    # Attempt restart
    log.info(f"  → Attempting restart of {service} (attempt {attempts + 1}/{MAX_ATTEMPTS})...")
    restart_ok, err = restart_service(service)

    if not restart_ok:
        log.warning(f"  Restart command failed for {service}: {err}")
        log_to_action_log(
            service,
            f"service restart attempt {attempts + 1}",
            "failed",
            f"Restart command failed: {err}",
            attempt_count=attempts + 1
        )
        write_event_log({
            "timestamp":   ts,
            "event_type":  "service_restart_failed",
            "service":     service,
            "attempt":     attempts + 1,
            "max_attempts": MAX_ATTEMPTS,
            "error":       err
        })

        # Check if we just hit max attempts
        if attempts + 1 >= MAX_ATTEMPTS:
            _escalate(service, config, attempts + 1)
        return

    # Wait and verify
    log.info(f"  Waiting {RESTART_WAIT_SEC}s to verify {service} came back up...")
    time.sleep(RESTART_WAIT_SEC)

    if is_service_active(service):
        log.info(f"  ✓ {service} is back up.")

        # If this service had prior failures, clear escalation state
        if attempts > 0:
            clear_escalation(service)

        log_to_action_log(
            service,
            f"service restart",
            "success",
            f"Service was down. Restart succeeded on attempt {attempts + 1}.",
            attempt_count=attempts + 1
        )
        write_event_log({
            "timestamp":  ts,
            "event_type": "service_restarted",
            "service":    service,
            "attempt":    attempts + 1,
            "result":     "success"
        })
    else:
        log.warning(f"  {service} still down after restart attempt {attempts + 1}.")
        log_to_action_log(
            service,
            f"service restart attempt {attempts + 1}",
            "failed",
            f"Service still down after restart. Attempt {attempts + 1}/{MAX_ATTEMPTS}.",
            attempt_count=attempts + 1
        )
        write_event_log({
            "timestamp":   ts,
            "event_type":  "service_still_down",
            "service":     service,
            "attempt":     attempts + 1,
            "max_attempts": MAX_ATTEMPTS,
        })

        # Check if we just hit max attempts
        if attempts + 1 >= MAX_ATTEMPTS:
            _escalate(service, config, attempts + 1)


def _escalate(service, config, attempts):
    """
    Escalation response after MAX_ATTEMPTS failures:
    Block the service port via iptables and escalate to action_log + ELK.
    """
    port     = config["port"]
    protocol = config["protocol"]
    ts       = datetime.now(timezone.utc).isoformat()

    log.warning(f"\n  !! ESCALATING {service} after {attempts} failed restart attempts")
    log.warning(f"  → Blocking port {port}/{protocol} via iptables...")

    block_ok, block_err = block_port(port, protocol)

    if block_ok:
        log.warning(f"  Port {port}/{protocol} blocked. Service isolated.")
    else:
        log.error(f"  iptables block failed: {block_err}")

    reason = (
        f"Service {service} failed to restart after {attempts} attempts. "
        f"Port {port}/{protocol} {'blocked via iptables' if block_ok else 'block FAILED: ' + block_err}. "
        f"Manual intervention required."
    )

    log_to_action_log(
        service,
        f"iptables block port {port}/{protocol} + escalate",
        "escalated",
        reason,
        attempt_count=attempts
    )

    write_event_log({
        "timestamp":    ts,
        "event_type":   "service_escalated",
        "service":      service,
        "attempts":     attempts,
        "port_blocked": port if block_ok else None,
        "protocol":     protocol,
        "iptables_ok":  block_ok,
        "reason":       reason
    })

    log.warning(f"  !! {service} escalated. Manual recovery required.")
    log.warning(f"  !! To recover: fix the issue, then run:")
    log.warning(f"     service {service} start")
    log.warning(f"     iptables -D INPUT -p {protocol} --dport {port} -j DROP")

# ─────────────────────────────────────────────────────────────────────────────
# CORE: CHECK

def check_services():
    """Single pass — check all monitored services and respond to any that are down."""
    log.info("=" * 60)
    log.info("Service Monitor — Integrity Check")
    log.info("=" * 60)

    ensure_action_log()

    down    = 0
    healthy = 0

    for service, config in MONITORED_SERVICES.items():
        if is_service_active(service):
            log.info(f"  OK: {service}")
            healthy += 1
        else:
            handle_down_service(service, config)
            down += 1

    log.info(f"\nCheck complete. {healthy} healthy, {down} down.")
    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# CORE: STATUS

def show_status():
    """Show current status of all monitored services."""
    log.info("=" * 60)
    log.info("Service Monitor — Current Status")
    log.info("=" * 60)

    for service, config in MONITORED_SERVICES.items():
        active   = is_service_active(service)
        attempts = get_attempt_count(service)
        escalated = is_escalated(service)

        status = "UP" if active else "DOWN"
        flags  = []
        if escalated:
            flags.append("ESCALATED")
        if attempts > 0 and not escalated:
            flags.append(f"{attempts} failed attempt(s)")

        flag_str = f"  [{', '.join(flags)}]" if flags else ""
        log.info(f"  {service:<20} {status:<6} port={config['port']}{flag_str}")

    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT

def main():
    parser = argparse.ArgumentParser(description="Service Integrity Monitor")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check",  action="store_true", help="Single pass check of all services")
    group.add_argument("--loop",   action="store_true", help="Continuous monitoring loop")
    group.add_argument("--status", action="store_true", help="Show current service states")

    parser.add_argument("--interval", type=int, default=LOOP_INTERVAL,
                        help=f"Seconds between loop checks (default: {LOOP_INTERVAL})")

    args = parser.parse_args()
    ensure_action_log()

    if args.check:
        check_services()
    elif args.loop:
        log.info(f"Starting service monitor in loop mode. Interval: {args.interval}s")
        while True:
            try:
                check_services()
            except Exception as e:
                log.error(f"Check failed: {e}")
            log.info(f"Sleeping {args.interval}s...")
            time.sleep(args.interval)
    elif args.status:
        show_status()


if __name__ == "__main__":
    main()

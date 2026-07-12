#!/usr/bin/env python3
"""
bruteforce_monitor.py — Brute Force Detection + Progressive Auto-Blocking
Part of the IoT Self-Healing Security System — Static Self-Healing Layer.

Monitors auth logs for failed login attempts. Applies progressive iptables
blocks per IP based on repeat offenses. Detects successful logins following
failed attempts — potential successful brute force indicator.

Progressive Block Policy:
    1st block  → 1 hour
    2nd block  → 5 hours
    3rd block  → permanent

Detection:
    - Failed password, Invalid user, authentication failure → failed attempt
    - Accepted password, Accepted publickey → successful login
    - Successful login after failures → CRITICAL alert (possible breach)

Usage:
    python3 bruteforce_monitor.py --check                  # Single pass
    python3 bruteforce_monitor.py --loop                   # Continuous loop
    python3 bruteforce_monitor.py --loop --interval 60     # Custom interval
    python3 bruteforce_monitor.py --status                 # Show all blocked IPs
    python3 bruteforce_monitor.py --unblock <ip>           # Manual unblock

Cron (every minute):
    * * * * * /usr/bin/python3 /opt/self_healing/bruteforce_monitor.py --check >> /var/log/self_healing/bruteforce_monitor.log 2>&1
"""

import os
import sys
import re
import json
import sqlite3
import logging
import argparse
import subprocess
import time
from datetime import datetime, timezone, timedelta
from collections import defaultdict

from config_loader import load_policy, positive_int

# ─────────────────────────────────────────────────────────────────────────────
# CONFIG

_POLICY = load_policy("bruteforce_monitor")
THRESHOLD = positive_int(_POLICY["threshold"], "bruteforce_monitor.threshold")
WINDOW_MINUTES = positive_int(
    _POLICY["window_minutes"], "bruteforce_monitor.window_minutes"
)
LOOP_INTERVAL = positive_int(
    _POLICY["loop_interval_seconds"], "bruteforce_monitor.loop_interval_seconds"
)

# Progressive block durations — index = (block_count - 1)
# block_count 1 → 1h, 2 → 5h, 3+ → permanent
BLOCK_SCHEDULE = [
    timedelta(hours=value) if value is not None else None
    for value in _POLICY["block_schedule_hours"]
]

# ─────────────────────────────────────────────────────────────────────────────
# PATHS

BASE_DIR         = "/opt/self_healing"
DB_PATH          = f"{BASE_DIR}/cve_cache.db"
BLOCKED_IPS_FILE = f"{BASE_DIR}/fim/blocked_ips.json"
BF_LOG           = "/var/log/self_healing/bruteforce_monitor.log"
BF_EVENTS_LOG    = "/var/log/self_healing/bruteforce_events.log"
AUTH_LOG         = "/var/log/auth.log"

# ─────────────────────────────────────────────────────────────────────────────
# LOG PATTERNS

# Failed attempt patterns — captures IP address
FAILED_PATTERNS = [
    re.compile(r"Failed password for .+ from ([\d.]+)"),
    re.compile(r"Failed password for invalid user .+ from ([\d.]+)"),
    re.compile(r"Invalid user .+ from ([\d.]+)"),
    re.compile(r"authentication failure.*rhost=([\d.]+)"),
    re.compile(r"error: maximum authentication attempts exceeded.*from ([\d.]+)"),
]

# Successful login patterns — captures IP address
SUCCESS_PATTERNS = [
    re.compile(r"Accepted password for .+ from ([\d.]+)"),
    re.compile(r"Accepted publickey for .+ from ([\d.]+)"),
    re.compile(r"session opened for user .+ by .+\(uid=\d+\)"),
]

# ─────────────────────────────────────────────────────────────────────────────
# LOGGING

os.makedirs(os.path.dirname(BF_LOG), exist_ok=True)
os.makedirs(os.path.dirname(BLOCKED_IPS_FILE), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(BF_LOG),
        logging.StreamHandler(sys.stdout)
    ]
)
log = logging.getLogger("bruteforce_monitor")

# ─────────────────────────────────────────────────────────────────────────────
# IPTABLES

def iptables_available():
    """Check if iptables is available on this system."""
    try:
        result = subprocess.run(["which", "iptables"],
                                capture_output=True, text=True)
        return result.returncode == 0
    except Exception:
        return False

IPTABLES = iptables_available()


def block_ip(ip):
    """Block an IP via iptables INPUT chain. Returns (success, error)."""
    if not IPTABLES:
        log.warning(f"  iptables not available — logging block only for {ip}")
        return False, "iptables not installed"
    try:
        # Check if rule already exists to avoid duplicates
        check = subprocess.run(
            ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True
        )
        if check.returncode == 0:
            return True, ""  # Already blocked

        result = subprocess.run(
            ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True, text=True
        )
        return result.returncode == 0, result.stderr.strip()
    except Exception as e:
        return False, str(e)


def unblock_ip(ip):
    """Remove iptables block for an IP. Returns (success, error)."""
    if not IPTABLES:
        return False, "iptables not installed"
    try:
        result = subprocess.run(
            ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True, text=True
        )
        return result.returncode == 0, result.stderr.strip()
    except Exception as e:
        return False, str(e)

# ─────────────────────────────────────────────────────────────────────────────
# BLOCKED IPS STATE

def load_blocked_ips():
    """Load blocked IPs state from JSON file."""
    if not os.path.exists(BLOCKED_IPS_FILE):
        return {}
    try:
        with open(BLOCKED_IPS_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def save_blocked_ips(data):
    """Save blocked IPs state to JSON file."""
    with open(BLOCKED_IPS_FILE, "w") as f:
        json.dump(data, f, indent=2)
    os.chmod(BLOCKED_IPS_FILE, 0o600)


def get_block_duration(block_count):
    """
    Return block duration for the given offense count.
    Returns timedelta or None (permanent).
    """
    idx = min(block_count - 1, len(BLOCK_SCHEDULE) - 1)
    return BLOCK_SCHEDULE[idx]


def block_duration_label(block_count):
    """Human-readable block duration label."""
    duration = get_block_duration(block_count)
    if duration is None:
        return "PERMANENT"
    hours = int(duration.total_seconds() // 3600)
    return f"{hours} hour{'s' if hours != 1 else ''}"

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


def log_to_action_log(ip, action, result, reason, severity="HIGH", attempts=0):
    conn = get_db()
    cur = conn.cursor()
    ts = datetime.now(timezone.utc).isoformat()
    cur.execute("""
        INSERT INTO action_log
        (cve_id, package, severity, action_taken, result, attempt_count, reason, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, ("BRUTEFORCE", ip, severity, action, result, attempts, reason, ts))
    conn.commit()
    conn.close()


def write_event_log(event):
    with open(BF_EVENTS_LOG, "a") as f:
        f.write(json.dumps(event) + "\n")

# ─────────────────────────────────────────────────────────────────────────────
# LOG PARSING

def parse_auth_log(window_minutes):
    """
    Parse /var/log/auth.log for the last `window_minutes` minutes.
    Returns:
        failed  : { ip → [datetime, ...] }
        success : { ip → [datetime, ...] }
    """
    failed  = defaultdict(list)
    success = defaultdict(list)

    if not os.path.exists(AUTH_LOG):
        log.warning(f"Auth log not found: {AUTH_LOG}")
        return failed, success

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    current_year = datetime.now().year

    with open(AUTH_LOG, "r", errors="replace") as f:
        for line in f:
            # Parse timestamp — auth.log format: "Mar  7 15:49:47"
            ts = _parse_log_timestamp(line, current_year)
            if ts is None or ts < cutoff:
                continue

            # Check failed patterns
            matched = False
            for pattern in FAILED_PATTERNS:
                m = pattern.search(line)
                if m:
                    ip = m.group(1)
                    failed[ip].append(ts)
                    matched = True
                    break

            if matched:
                continue

            # Check success patterns
            for pattern in SUCCESS_PATTERNS:
                m = pattern.search(line)
                if m:
                    ip = m.group(1)
                    success[ip].append(ts)
                    break

    return failed, success


def _parse_log_timestamp(line, year):
    """
    Parse syslog-style timestamp from auth.log line.
    Format: 'Mar  7 15:49:47' or 'Mar 07 15:49:47'
    Returns timezone-aware datetime or None.
    """
    try:
        parts = line.split()
        if len(parts) < 3:
            return None
        ts_str = f"{parts[0]} {parts[1]} {parts[2]} {year}"
        dt = datetime.strptime(ts_str, "%b %d %H:%M:%S %Y")
        return dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None

# ─────────────────────────────────────────────────────────────────────────────
# CORE: AUTO-UNBLOCK EXPIRED BLOCKS

def process_expired_blocks(blocked_ips):
    """
    Check all blocked IPs for expired block durations.
    Unblock those that have passed their expiry. Skip permanent blocks.
    Returns updated blocked_ips dict.
    """
    now = datetime.now(timezone.utc)
    to_unblock = []

    for ip, info in blocked_ips.items():
        # Permanent block — never expires
        if info.get("permanent"):
            continue

        expires_at = info.get("expires_at")
        if not expires_at:
            continue

        expiry_dt = datetime.fromisoformat(expires_at)
        if now >= expiry_dt:
            to_unblock.append(ip)

    for ip in to_unblock:
        info = blocked_ips[ip]
        log.info(f"  → Unblocking {ip} (block expired after {info.get('duration_label', '?')})")

        ok, err = unblock_ip(ip)
        ts = datetime.now(timezone.utc).isoformat()

        # Mark as unblocked but keep history
        blocked_ips[ip]["currently_blocked"] = False
        blocked_ips[ip]["unblocked_at"] = ts

        log_to_action_log(
            ip,
            f"auto_unblock after {info.get('duration_label', '?')}",
            "success" if ok else "iptables_unavailable",
            f"Block duration expired. IP unblocked. block_count={info.get('block_count', 1)}"
        )
        write_event_log({
            "timestamp":   ts,
            "event_type":  "ip_unblocked",
            "ip":          ip,
            "block_count": info.get("block_count", 1),
            "reason":      "block_duration_expired",
            "iptables_ok": ok
        })

    return blocked_ips

# ─────────────────────────────────────────────────────────────────────────────
# CORE: HANDLE BRUTE FORCE DETECTION

def handle_brute_force(ip, attempts, blocked_ips):
    """
    Apply progressive block to an IP that exceeded the threshold.
    Updates blocked_ips in place.
    """
    ts  = datetime.now(timezone.utc).isoformat()
    now = datetime.now(timezone.utc)

    existing    = blocked_ips.get(ip, {})
    block_count = existing.get("block_count", 0) + 1
    duration    = get_block_duration(block_count)
    label       = block_duration_label(block_count)
    permanent   = duration is None
    expires_at  = None if permanent else (now + duration).isoformat()

    log.warning(f"\n  !! BRUTE FORCE DETECTED: {ip}")
    log.warning(f"     Failed attempts : {attempts} in {WINDOW_MINUTES} min")
    log.warning(f"     Offense count   : {block_count}")
    log.warning(f"     Block duration  : {label}")

    ok, err = block_ip(ip)

    blocked_ips[ip] = {
        "ip":              ip,
        "block_count":     block_count,
        "currently_blocked": True,
        "permanent":       permanent,
        "blocked_at":      ts,
        "expires_at":      expires_at,
        "duration_label":  label,
        "failed_attempts": attempts,
        "iptables_ok":     ok
    }

    severity = "CRITICAL" if permanent else "HIGH"

    log_to_action_log(
        ip,
        f"iptables block — {label}",
        "success" if ok else "iptables_unavailable",
        f"Brute force detected. {attempts} failed attempts in {WINDOW_MINUTES} min. "
        f"Offense #{block_count}. Block: {label}.",
        severity=severity,
        attempts=attempts
    )

    write_event_log({
        "timestamp":       ts,
        "event_type":      "ip_blocked",
        "ip":              ip,
        "failed_attempts": attempts,
        "window_minutes":  WINDOW_MINUTES,
        "block_count":     block_count,
        "duration":        label,
        "permanent":       permanent,
        "expires_at":      expires_at,
        "iptables_ok":     ok,
        "iptables_error":  err if not ok else None
    })

    if ok:
        log.warning(f"  → {ip} blocked via iptables for {label}")
    else:
        log.warning(f"  → iptables unavailable — logged only: {err}")


def handle_successful_login_after_failures(ip, fail_count, success_count, blocked_ips):
    """
    Alert when an IP with prior failed attempts achieves a successful login.
    This is a potential successful brute force — CRITICAL alert.
    """
    ts = datetime.now(timezone.utc).isoformat()

    log.warning(f"\n  !! POSSIBLE SUCCESSFUL BRUTE FORCE: {ip}")
    log.warning(f"     Failed attempts before success : {fail_count}")
    log.warning(f"     Successful logins detected     : {success_count}")
    log.warning(f"     Action: CRITICAL alert — manual investigation required")

    # Record in blocked_ips state for tracking
    if ip in blocked_ips:
        blocked_ips[ip]["successful_login_detected"] = True
        blocked_ips[ip]["successful_login_at"] = ts
    else:
        blocked_ips[ip] = {
            "ip":                        ip,
            "block_count":               0,
            "currently_blocked":         False,
            "permanent":                 False,
            "successful_login_detected": True,
            "successful_login_at":       ts,
            "failed_attempts_before":    fail_count
        }

    log_to_action_log(
        ip,
        "alert — successful login after failed attempts",
        "escalated",
        f"POSSIBLE BRUTE FORCE SUCCESS: {fail_count} failed attempts followed by "
        f"{success_count} successful login(s). Manual investigation required.",
        severity="CRITICAL",
        attempts=fail_count
    )

    write_event_log({
        "timestamp":          ts,
        "event_type":         "possible_brute_force_success",
        "ip":                 ip,
        "failed_attempts":    fail_count,
        "successful_logins":  success_count,
        "severity":           "CRITICAL",
        "action":             "escalated — manual investigation required"
    })

# ─────────────────────────────────────────────────────────────────────────────
# CORE: CHECK

def check(blocked_ips):
    """
    Single pass:
    1. Auto-unblock expired blocks
    2. Parse auth log for current window
    3. Block IPs exceeding threshold
    4. Alert on successful logins after failures
    """
    log.info("=" * 60)
    log.info("Brute Force Monitor — Check")
    log.info("=" * 60)

    # Step 1 — process expired blocks
    blocked_ips = process_expired_blocks(blocked_ips)

    # Step 2 — parse auth log
    failed, success = parse_auth_log(WINDOW_MINUTES)

    if not failed and not success:
        log.info("  No relevant auth events in current window.")
        log.info(f"  Blocked IPs: {sum(1 for v in blocked_ips.values() if v.get('currently_blocked'))}")
        log.info("=" * 60)
        return blocked_ips

    # Step 3 — check each IP with failed attempts
    new_blocks = 0
    for ip, timestamps in failed.items():
        attempt_count = len(timestamps)

        # Skip IPs already permanently blocked
        info = blocked_ips.get(ip, {})
        if info.get("permanent") and info.get("currently_blocked"):
            log.info(f"  {ip} — {attempt_count} attempts (already permanently blocked)")
            continue

        # Skip IPs currently in a temporary block
        if info.get("currently_blocked"):
            log.info(f"  {ip} — {attempt_count} attempts (currently blocked until {info.get('expires_at', '?')})")
            continue

        if attempt_count >= THRESHOLD:
            handle_brute_force(ip, attempt_count, blocked_ips)
            new_blocks += 1
        else:
            log.info(f"  {ip} — {attempt_count} failed attempt(s) (threshold: {THRESHOLD})")

    # Step 4 — check for successful logins after failures
    for ip, success_times in success.items():
        if ip in failed and len(failed[ip]) > 0:
            handle_successful_login_after_failures(
                ip, len(failed[ip]), len(success_times), blocked_ips
            )

    total_blocked = sum(1 for v in blocked_ips.values() if v.get("currently_blocked"))
    log.info(f"\nCheck complete. New blocks: {new_blocks}. Total blocked IPs: {total_blocked}.")
    log.info("=" * 60)

    return blocked_ips

# ─────────────────────────────────────────────────────────────────────────────
# CORE: STATUS

def show_status(blocked_ips):
    now = datetime.now(timezone.utc)
    log.info("=" * 60)
    log.info("Brute Force Monitor — Blocked IPs")
    log.info("=" * 60)

    active = {ip: v for ip, v in blocked_ips.items() if v.get("currently_blocked")}
    flagged = {ip: v for ip, v in blocked_ips.items() if v.get("successful_login_detected")}

    if not active and not flagged:
        log.info("  No blocked IPs and no flagged IPs.")
    
    if active:
        log.info(f"\n  Currently blocked ({len(active)}):")
        for ip, info in active.items():
            if info.get("permanent"):
                remaining = "PERMANENT"
            else:
                expiry = datetime.fromisoformat(info["expires_at"])
                remaining_sec = max(0, int((expiry - now).total_seconds()))
                remaining = f"expires in {remaining_sec // 60}m {remaining_sec % 60}s"
            log.info(f"    {ip:<20} offense #{info.get('block_count',1)}  {info.get('duration_label','?')}  {remaining}")

    if flagged:
        log.info(f"\n  Flagged — possible successful brute force ({len(flagged)}):")
        for ip, info in flagged.items():
            log.info(f"    {ip:<20} {info.get('failed_attempts_before','?')} failures → success at {info.get('successful_login_at','?')}")

    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# CORE: MANUAL UNBLOCK

def manual_unblock(ip, blocked_ips):
    if ip not in blocked_ips:
        log.info(f"  {ip} not found in blocked IPs list.")
        return blocked_ips

    ok, err = unblock_ip(ip)
    ts = datetime.now(timezone.utc).isoformat()

    blocked_ips[ip]["currently_blocked"] = False
    blocked_ips[ip]["unblocked_at"] = ts
    blocked_ips[ip]["manual_unblock"] = True

    log_to_action_log(
        ip,
        "manual_unblock",
        "success" if ok else "iptables_unavailable",
        f"Manual unblock by admin. Previous block_count={blocked_ips[ip].get('block_count',1)}"
    )
    write_event_log({
        "timestamp":   ts,
        "event_type":  "ip_manual_unblock",
        "ip":          ip,
        "iptables_ok": ok
    })

    log.info(f"  {ip} unblocked {'successfully' if ok else '(iptables unavailable — state cleared)'}.")
    return blocked_ips

# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT

def main():
    parser = argparse.ArgumentParser(description="Brute Force Detection + Progressive Blocking")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check",    action="store_true", help="Single pass check")
    group.add_argument("--loop",     action="store_true", help="Continuous monitoring loop")
    group.add_argument("--status",   action="store_true", help="Show blocked IPs")
    group.add_argument("--unblock",  metavar="IP",        help="Manually unblock an IP")

    parser.add_argument("--interval", type=int, default=LOOP_INTERVAL,
                        help=f"Loop interval in seconds (default: {LOOP_INTERVAL})")

    args = parser.parse_args()
    ensure_action_log()

    blocked_ips = load_blocked_ips()

    if args.check:
        blocked_ips = check(blocked_ips)
        save_blocked_ips(blocked_ips)

    elif args.loop:
        log.info(f"Starting brute force monitor. Interval: {args.interval}s")
        while True:
            try:
                blocked_ips = check(blocked_ips)
                save_blocked_ips(blocked_ips)
            except Exception as e:
                log.error(f"Check failed: {e}")
            time.sleep(args.interval)

    elif args.status:
        show_status(blocked_ips)

    elif args.unblock:
        blocked_ips = manual_unblock(args.unblock, blocked_ips)
        save_blocked_ips(blocked_ips)


if __name__ == "__main__":
    main()

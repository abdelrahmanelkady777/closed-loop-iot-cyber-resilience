#!/usr/bin/env python3
"""
process_monitor.py — Unauthorized Process Detection
Part of the IoT Self-Healing Security System — Static Self-Healing Layer.

Builds a validated dynamic whitelist of trusted processes at init time.
On check: kills any process not in the whitelist, logs and alerts.

Validation layers at --init:
    1. Known bad name check    — rejects processes matching malicious name patterns
    2. Executable path check   — rejects processes running from /tmp, /dev/shm, deleted paths
    3. Parent process check    — rejects processes spawned by services (not init/systemd/cron)
    4. File ownership check    — rejects processes whose binary is not root-owned

Usage:
    python3 /opt/self_healing/process_monitor.py --init     # Build validated whitelist
    python3 /opt/self_healing/process_monitor.py --check    # Detect and kill unauthorized processes
    python3 /opt/self_healing/process_monitor.py --status   # Show whitelist summary
    python3 /opt/self_healing/process_monitor.py --whitelist # Print full trusted process list

Cron (every 5 minutes):
    */5 * * * * /usr/bin/python3 /opt/self_healing/process_monitor.py --check >> /var/log/self_healing/process_monitor.log 2>&1
"""

import os
import sys
import json
import sqlite3
import logging
import argparse
import subprocess
import re
from datetime import datetime, timezone

from config_loader import load_json_config

# ─────────────────────────────────────────────────────────────────────────────
# PATHS

BASE_DIR        = "/opt/self_healing"
WHITELIST_FILE  = f"{BASE_DIR}/fim/process_whitelist.json"
DB_PATH         = f"{BASE_DIR}/cve_cache.db"
PM_LOG          = "/var/log/self_healing/process_monitor.log"
PM_EVENTS_LOG   = "/var/log/self_healing/process_events.log"

# ─────────────────────────────────────────────────────────────────────────────
# TRUSTED PARENT PROCESSES
# Processes spawned by these parents are considered legitimate

_PROCESS_POLICY = load_json_config("process_policy.json")
TRUSTED_PARENTS = set(_PROCESS_POLICY["trusted_parents"])

# ─────────────────────────────────────────────────────────────────────────────
# TRUSTED EXECUTABLE DIRECTORIES
# Binaries running from outside these paths are suspicious

TRUSTED_PATHS = set(_PROCESS_POLICY["trusted_paths"])

# ─────────────────────────────────────────────────────────────────────────────
# KNOWN MALICIOUS PROCESS NAMES / PATTERNS
# Any process matching these is killed immediately — never whitelisted

MALICIOUS_PATTERNS = list(_PROCESS_POLICY["malicious_patterns"])

# ─────────────────────────────────────────────────────────────────────────────
# SUSPICIOUS PATHS — processes running from here are always rejected

SUSPICIOUS_PATHS = list(_PROCESS_POLICY["suspicious_paths"])

# ─────────────────────────────────────────────────────────────────────────────
# LOGGING SETUP

os.makedirs(os.path.dirname(PM_LOG), exist_ok=True)
os.makedirs(os.path.dirname(WHITELIST_FILE), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(PM_LOG),
        logging.StreamHandler(sys.stdout)
    ]
)
log = logging.getLogger("process_monitor")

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


def log_to_action_log(process_name, action_taken, result, reason):
    conn = get_db()
    cur = conn.cursor()
    ts = datetime.now(timezone.utc).isoformat()
    cur.execute("""
        INSERT INTO action_log
        (cve_id, package, severity, action_taken, result, reason, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, ("PROCESS", process_name, "CRITICAL", action_taken, result, reason, ts))
    conn.commit()
    conn.close()


def write_event_log(event: dict):
    with open(PM_EVENTS_LOG, "a") as f:
        f.write(json.dumps(event) + "\n")

# ─────────────────────────────────────────────────────────────────────────────
# PROCESS INSPECTION

def get_all_processes():
    """
    Return list of process dicts for all running processes.
    Each dict: { pid, name, cmdline, exe, ppid, parent_name, uid }
    """
    processes = []

    for pid_str in os.listdir("/proc"):
        if not pid_str.isdigit():
            continue
        pid = int(pid_str)
        proc = read_process(pid)
        if proc:
            processes.append(proc)

    return processes


def read_process(pid):
    """Read process info from /proc/PID."""
    try:
        # Name
        with open(f"/proc/{pid}/comm") as f:
            name = f.read().strip()

        # Full cmdline
        with open(f"/proc/{pid}/cmdline") as f:
            cmdline = f.read().replace("\x00", " ").strip()

        # Executable path
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except Exception:
            exe = ""

        # Status — ppid and uid
        ppid = 0
        uid  = 0
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                elif line.startswith("Uid:"):
                    uid = int(line.split()[1])

        # Parent name
        parent_name = ""
        try:
            with open(f"/proc/{ppid}/comm") as f:
                parent_name = f.read().strip()
        except Exception:
            pass

        return {
            "pid":         pid,
            "name":        name,
            "cmdline":     cmdline,
            "exe":         exe,
            "ppid":        ppid,
            "parent_name": parent_name,
            "uid":         uid,
        }

    except Exception:
        return None

# ─────────────────────────────────────────────────────────────────────────────
# VALIDATION LAYERS

def check_malicious_name(proc):
    """
    Layer 1 — Check process name and cmdline against known malicious patterns.
    Returns (is_malicious, reason).
    """
    target = f"{proc['name']} {proc['cmdline']}".lower()
    for pattern in MALICIOUS_PATTERNS:
        if re.search(pattern, target, re.IGNORECASE):
            return True, f"Matches malicious pattern: {pattern}"
    return False, ""


def check_executable_path(proc):
    """
    Layer 2 — Check if the process is running from a suspicious path.
    Returns (is_suspicious, reason).
    """
    exe = proc["exe"]

    # Process whose binary was deleted from disk — strong indicator of malware
    if "(deleted)" in exe:
        return True, f"Executable deleted from disk: {exe}"

    # Running from a suspicious temp/shm directory
    for sus_path in SUSPICIOUS_PATHS:
        if exe.startswith(sus_path):
            return True, f"Running from suspicious path: {exe}"

    # Kernel threads have empty exe — that's fine
    if not exe:
        return False, ""

    # Check if exe is within a trusted path
    in_trusted = any(exe.startswith(tp) for tp in TRUSTED_PATHS)
    if not in_trusted:
        return True, f"Executable outside trusted paths: {exe}"

    return False, ""


def check_parent_process(proc):
    """
    Layer 3 — Check if the process was spawned by a suspicious parent.
    Services (redis, apache, vsftpd etc.) should never spawn shells or interpreters.
    Returns (is_suspicious, reason).
    """
    parent = proc["parent_name"].lower()
    name   = proc["name"].lower()

    # These service processes should never be spawning child processes
    suspicious_service_parents = {
        "redis-server", "apache2", "vsftpd", "mysqld", "mariadb",
        "mosquitto", "nginx", "lighttpd", "sshd"
    }

    # Shell or interpreter spawned by a service — classic exploitation indicator
    shell_names = {"bash", "sh", "dash", "zsh", "python", "python3", "perl", "ruby", "php"}

    if parent in suspicious_service_parents and name in shell_names:
        return True, f"Shell/interpreter '{name}' spawned by service '{parent}' — possible exploitation"

    return False, ""


def check_file_ownership(proc):
    """
    Layer 4 — Verify the executable is owned by root.
    User-owned binaries in system paths are suspicious.
    Returns (is_suspicious, reason).
    """
    exe = proc["exe"]
    if not exe or "(deleted)" in exe or not os.path.exists(exe):
        return False, ""

    try:
        stat = os.stat(exe)
        owner_uid = stat.st_uid
        if owner_uid != 0:
            return True, f"Executable not root-owned (uid={owner_uid}): {exe}"
    except Exception:
        pass

    return False, ""


def validate_process(proc):
    """
    Run all four validation layers against a process.
    Returns (is_trusted, rejection_reason).
    """
    # Layer 1
    bad, reason = check_malicious_name(proc)
    if bad:
        return False, f"[L1-MALICIOUS NAME] {reason}"

    # Layer 2
    bad, reason = check_executable_path(proc)
    if bad:
        return False, f"[L2-SUSPICIOUS PATH] {reason}"

    # Layer 3
    bad, reason = check_parent_process(proc)
    if bad:
        return False, f"[L3-SUSPICIOUS PARENT] {reason}"

    # Layer 4
    bad, reason = check_file_ownership(proc)
    if bad:
        return False, f"[L4-OWNERSHIP] {reason}"

    return True, ""

# ─────────────────────────────────────────────────────────────────────────────
# KILL

def kill_process(pid, name, reason, dry_run=False):
    """Kill a process and log the action."""
    ts = datetime.now(timezone.utc).isoformat()

    if dry_run:
        log.warning(f"  [DRY-RUN] Would kill PID {pid} ({name}): {reason}")
        return True

    try:
        os.kill(pid, 9)
        log.warning(f"  KILLED PID {pid} ({name})")

        log_to_action_log(
            name,
            f"kill -9 PID {pid}",
            "success",
            reason
        )
        write_event_log({
            "timestamp":   ts,
            "event_type":  "process_killed",
            "pid":         pid,
            "name":        name,
            "reason":      reason,
            "action":      "kill -9"
        })
        return True

    except ProcessLookupError:
        log.info(f"  PID {pid} ({name}) already exited.")
        return True
    except PermissionError:
        log.error(f"  Permission denied killing PID {pid} ({name}). Run as root.")
        return False
    except Exception as e:
        log.error(f"  Failed to kill PID {pid} ({name}): {e}")
        return False

# ─────────────────────────────────────────────────────────────────────────────
# CORE: INIT

def init_whitelist():
    """
    Enumerate all running processes, validate each through all four layers,
    build a trusted whitelist from processes that pass, kill those that don't.
    """
    log.info("=" * 60)
    log.info("Process Monitor — Building Validated Whitelist")
    log.info("=" * 60)

    ensure_action_log()
    processes = get_all_processes()
    log.info(f"Found {len(processes)} running processes. Validating...\n")

    whitelist  = {}
    rejected   = []
    trusted    = 0

    for proc in processes:
        is_trusted, reason = validate_process(proc)

        if not is_trusted:
            log.warning(f"  REJECTED: PID {proc['pid']} | {proc['name']} | {reason}")
            rejected.append(proc)

            # Kill immediately during init
            kill_process(proc["pid"], proc["name"], f"Rejected at init: {reason}")

            write_event_log({
                "timestamp":  datetime.now(timezone.utc).isoformat(),
                "event_type": "process_rejected_at_init",
                "pid":        proc["pid"],
                "name":       proc["name"],
                "cmdline":    proc["cmdline"],
                "exe":        proc["exe"],
                "reason":     reason
            })
        else:
            # Add to whitelist by process name
            # Use name as key — PIDs change, names don't
            if proc["name"] not in whitelist:
                whitelist[proc["name"]] = {
                    "name":        proc["name"],
                    "exe":         proc["exe"],
                    "parent_name": proc["parent_name"],
                    "first_seen":  datetime.now(timezone.utc).isoformat(),
                }
            trusted += 1

    # Save whitelist
    ts = datetime.now(timezone.utc).isoformat()
    whitelist_data = {
        "created_at":  ts,
        "total_trusted": trusted,
        "processes":   whitelist
    }

    os.makedirs(os.path.dirname(WHITELIST_FILE), exist_ok=True)
    with open(WHITELIST_FILE, "w") as f:
        json.dump(whitelist_data, f, indent=2)
    os.chmod(WHITELIST_FILE, 0o600)

    log.info(f"\nWhitelist built:")
    log.info(f"  Trusted  : {trusted} process names")
    log.info(f"  Rejected : {len(rejected)} processes (killed)")
    log.info(f"  Saved to : {WHITELIST_FILE}")
    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# CORE: CHECK

def check_processes(dry_run=False):
    """
    Compare all running processes against the whitelist.
    Unauthorized processes are validated through all four layers then killed.
    """
    log.info("=" * 60)
    log.info("Process Monitor — Integrity Check")
    log.info("=" * 60)

    ensure_action_log()

    if not os.path.exists(WHITELIST_FILE):
        log.error("No whitelist found. Run --init first.")
        return

    with open(WHITELIST_FILE) as f:
        whitelist_data = json.load(f)

    trusted_names = set(whitelist_data["processes"].keys())
    processes     = get_all_processes()

    unauthorized = 0
    checked      = 0

    for proc in processes:
        name = proc["name"]
        checked += 1

        # Process is in whitelist — still run layer 1 and 2
        # to catch whitelisted names used as cover by malware
        if name in trusted_names:
            # Layer 1 — even whitelisted names can have malicious cmdlines
            bad, reason = check_malicious_name(proc)
            if bad:
                log.warning(f"  WHITELISTED NAME BUT MALICIOUS CMDLINE: {name} PID {proc['pid']}")
                kill_process(proc["pid"], name,
                             f"Whitelisted name with malicious cmdline: {reason}", dry_run)
                unauthorized += 1
                continue

            # Layer 2 — whitelisted name running from wrong path
            bad, reason = check_executable_path(proc)
            if bad:
                log.warning(f"  WHITELISTED NAME BUT SUSPICIOUS PATH: {name} PID {proc['pid']}")
                kill_process(proc["pid"], name,
                             f"Whitelisted name at suspicious path: {reason}", dry_run)
                unauthorized += 1
                continue

            log.info(f"  OK: {name} (PID {proc['pid']})")
            continue

        # Process not in whitelist — run full validation
        is_trusted, reason = validate_process(proc)

        if not is_trusted:
            # Clearly malicious — kill immediately
            log.warning(f"\n  !! UNAUTHORIZED + MALICIOUS: {name} PID {proc['pid']}")
            log.warning(f"     Cmdline : {proc['cmdline'][:80]}")
            log.warning(f"     Exe     : {proc['exe']}")
            log.warning(f"     Reason  : {reason}")
            kill_process(proc["pid"], name, reason, dry_run)
            unauthorized += 1

        else:
            # Not in whitelist but passed validation — could be a new legitimate
            # process started after --init (e.g. a cron job, new service)
            # Log and alert but do NOT kill — escalate for review
            log.warning(f"\n  !! NEW UNWHITELISTED PROCESS: {name} PID {proc['pid']}")
            log.warning(f"     Cmdline : {proc['cmdline'][:80]}")
            log.warning(f"     Exe     : {proc['exe']}")
            log.warning(f"     Action  : Escalated for manual review (passed validation layers)")

            ts = datetime.now(timezone.utc).isoformat()
            log_to_action_log(
                name,
                "alert — unwhitelisted process (passed validation)",
                "escalated",
                f"Process not in whitelist but passed all validation layers. Manual review required. Cmdline: {proc['cmdline'][:120]}"
            )
            write_event_log({
                "timestamp":  ts,
                "event_type": "process_unwhitelisted",
                "pid":        proc["pid"],
                "name":       name,
                "cmdline":    proc["cmdline"],
                "exe":        proc["exe"],
                "action":     "escalated — manual review"
            })
            unauthorized += 1

    log.info(f"\nCheck complete. {checked} processes checked, {unauthorized} unauthorized found.")
    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# CORE: STATUS + WHITELIST DISPLAY

def show_status():
    if not os.path.exists(WHITELIST_FILE):
        log.info("No whitelist found. Run --init first.")
        return

    with open(WHITELIST_FILE) as f:
        data = json.load(f)

    log.info("=" * 60)
    log.info("Process Monitor — Whitelist Status")
    log.info(f"  Created   : {data.get('created_at', 'N/A')}")
    log.info(f"  Trusted   : {data.get('total_trusted', 0)} process names")
    log.info("=" * 60)


def show_whitelist():
    if not os.path.exists(WHITELIST_FILE):
        log.info("No whitelist found. Run --init first.")
        return

    with open(WHITELIST_FILE) as f:
        data = json.load(f)

    log.info("=" * 60)
    log.info("Process Monitor — Trusted Process List")
    log.info("=" * 60)
    for name, info in sorted(data["processes"].items()):
        log.info(f"  {name:<30} exe={info['exe']}")
    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT

def main():
    parser = argparse.ArgumentParser(description="Unauthorized Process Detection Agent")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init",      action="store_true", help="Build validated process whitelist")
    group.add_argument("--check",     action="store_true", help="Check running processes against whitelist")
    group.add_argument("--status",    action="store_true", help="Show whitelist summary")
    group.add_argument("--whitelist", action="store_true", help="Print full trusted process list")

    parser.add_argument("--dry-run", action="store_true",
                        help="Detect but do not kill. Log only.")

    args = parser.parse_args()

    ensure_action_log()

    if args.init:
        init_whitelist()
    elif args.check:
        check_processes(dry_run=args.dry_run)
    elif args.status:
        show_status()
    elif args.whitelist:
        show_whitelist()


if __name__ == "__main__":
    main()

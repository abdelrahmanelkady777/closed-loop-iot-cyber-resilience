#!/usr/bin/env python3
"""
fim_agent.py — File Integrity Monitor + Triggered Credential Rotation
Part of the IoT Self-Healing Security System.

Monitors critical configuration files via SHA256 hashing.
On tamper detection: restores from backup, rotates credentials, restarts service, alerts.

Usage:
    python3 /opt/self_healing/fim_agent.py --init                     # Create baseline + backups
    python3 /opt/self_healing/fim_agent.py --check                    # Check integrity and act on violations
    python3 /opt/self_healing/fim_agent.py --authorize                # Open 30-min maintenance window (default)
    python3 /opt/self_healing/fim_agent.py --authorize --duration 60  # Open 60-min maintenance window
    python3 /opt/self_healing/fim_agent.py --authorize --reason "updating redis config"
    python3 /opt/self_healing/fim_agent.py --revoke                   # Close maintenance window immediately
    python3 /opt/self_healing/fim_agent.py --status                   # Show current window status

Cron (every 10 minutes):
    */10 * * * * /usr/bin/python3 /opt/self_healing/fim_agent.py --check >> /var/log/self_healing/fim.log 2>&1
"""

import os
import sys
import json
import hashlib
import shutil
import sqlite3
import secrets
import subprocess
import logging
import argparse
import glob
import pwd
import grp
from config_loader import load_json_config
from datetime import datetime, timezone

# ─────────────────────────────────────────────────────────────────────────────
# PATHS

FIM_DIR          = "/opt/self_healing/fim"
BASELINE_FILE    = f"{FIM_DIR}/baseline.json"
BACKUP_DIR       = f"{FIM_DIR}/backups"
CREDS_FILE       = f"{FIM_DIR}/rotated_credentials.json"
AUTH_WINDOW_FILE = f"{FIM_DIR}/auth_window.json"
DB_PATH          = "/opt/self_healing/cve_cache.db"
FIM_LOG          = "/var/log/self_healing/fim.log"
FIM_EVENTS_LOG   = "/var/log/self_healing/fim_events.log"

# ─────────────────────────────────────────────────────────────────────────────
# MONITORED FILES
# Format: path → { service, rotate, restart, description }
#
# rotate values:
#   None        = alert only, no rotation
#   "redis"     = update requirepass in redis.conf
#   "mariadb"   = ALTER USER via socket
#   "mosquitto" = mosquitto_passwd on pwfile
#   "vsftpd"    = chpasswd for ftp system user

_FIM_POLICY = load_json_config("fim_policy.json")
MONITORED_FILES = _FIM_POLICY["monitored_files"]

# FTP system user to rotate password for
VSFTPD_USER = _FIM_POLICY["credential_targets"]["vsftpd_user"]

# MariaDB root credentials (socket auth — no password needed in container)
MARIADB_SOCKET = _FIM_POLICY["credential_targets"]["mariadb_socket"]
MARIADB_USER = _FIM_POLICY["credential_targets"]["mariadb_user"]

# Mosquitto pwfile path and default MQTT user
MOSQUITTO_PWFILE = _FIM_POLICY["credential_targets"]["mosquitto_password_file"]
MOSQUITTO_USER = _FIM_POLICY["credential_targets"]["mosquitto_user"]

# ─────────────────────────────────────────────────────────────────────────────
# FILE OWNERSHIP MAP
# After restore + rotation, ownership is explicitly reset to avoid
# permission errors when services start (e.g. Redis can't open its log file
# if redis.conf is owned by root after a FIM restore).

FILE_OWNERSHIP = {
    path: tuple(owner_group)
    for path, owner_group in _FIM_POLICY["file_ownership"].items()
}


def restore_ownership(filepath):
    """
    Reset file ownership and permissions after restore/rotation.
    Prevents services from failing due to root-owned config files.
    """
    if filepath not in FILE_OWNERSHIP:
        return
    user, group = FILE_OWNERSHIP[filepath]
    try:
        uid = pwd.getpwnam(user).pw_uid
        gid = grp.getgrnam(group).gr_gid
        os.chown(filepath, uid, gid)
        log.info(f"  → Ownership restored: {filepath} → {user}:{group}")
    except KeyError:
        log.warning(f"  → Could not restore ownership for {filepath}: user '{user}' or group '{group}' not found")
    except Exception as e:
        log.warning(f"  → Ownership restore failed for {filepath}: {e}")

os.makedirs(os.path.dirname(FIM_LOG), exist_ok=True)
os.makedirs(FIM_DIR, exist_ok=True)
os.makedirs(BACKUP_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(FIM_LOG),
        logging.StreamHandler(sys.stdout)
    ]
)
log = logging.getLogger("fim_agent")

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


def log_to_action_log(filepath, action_taken, result, reason):
    conn = get_db()
    cur = conn.cursor()
    ts = datetime.now(timezone.utc).isoformat()
    cur.execute("""
        INSERT INTO action_log
        (cve_id, package, severity, action_taken, result, reason, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        "FIM",
        filepath,
        "CRITICAL",
        action_taken,
        result,
        reason,
        ts
    ))
    conn.commit()
    conn.close()


def write_event_log(event: dict):
    """Write structured JSON event to fim_events.log for ELK pickup."""
    with open(FIM_EVENTS_LOG, "a") as f:
        f.write(json.dumps(event) + "\n")

# ─────────────────────────────────────────────────────────────────────────────
# AUTHORIZATION WINDOW

def open_auth_window(duration_minutes=30, reason="manual maintenance"):
    """
    Open a maintenance window during which file changes are treated as
    authorized — baseline is silently updated instead of triggering violation response.
    """
    ts_now    = datetime.now(timezone.utc)
    ts_until  = ts_now.replace(microsecond=0).isoformat()

    from datetime import timedelta
    expires   = (ts_now + timedelta(minutes=duration_minutes))
    ts_expires = expires.isoformat()

    window = {
        "authorized_by":    "admin",
        "authorized_at":    ts_until,
        "authorized_until": ts_expires,
        "duration_minutes": duration_minutes,
        "reason":           reason
    }

    with open(AUTH_WINDOW_FILE, "w") as f:
        json.dump(window, f, indent=2)
    os.chmod(AUTH_WINDOW_FILE, 0o600)

    log.info("=" * 60)
    log.info("FIM Agent — Maintenance Window OPENED")
    log.info(f"  Duration : {duration_minutes} minutes")
    log.info(f"  Expires  : {ts_expires}")
    log.info(f"  Reason   : {reason}")
    log.info("  Changes to monitored files will update baseline silently.")
    log.info("  Run --revoke to close the window early.")
    log.info("=" * 60)

    write_event_log({
        "timestamp":    ts_until,
        "event_type":   "auth_window_opened",
        "duration_min": duration_minutes,
        "expires":      ts_expires,
        "reason":       reason
    })

    log_to_action_log(
        "AUTH_WINDOW",
        "maintenance_window_opened",
        "success",
        f"Maintenance window opened for {duration_minutes} min. Reason: {reason}. Expires: {ts_expires}"
    )


def revoke_auth_window():
    """Close the maintenance window immediately."""
    if not os.path.exists(AUTH_WINDOW_FILE):
        log.info("No active maintenance window found.")
        return

    os.remove(AUTH_WINDOW_FILE)
    ts = datetime.now(timezone.utc).isoformat()
    log.info("Maintenance window REVOKED.")

    write_event_log({
        "timestamp":  ts,
        "event_type": "auth_window_revoked",
        "action":     "window_closed_manually"
    })

    log_to_action_log(
        "AUTH_WINDOW",
        "maintenance_window_revoked",
        "success",
        "Maintenance window closed manually before expiry."
    )


def get_auth_window_status():
    """
    Return (is_active, window_dict).
    is_active = True if a valid unexpired window exists.
    """
    if not os.path.exists(AUTH_WINDOW_FILE):
        return False, None

    try:
        with open(AUTH_WINDOW_FILE) as f:
            window = json.load(f)

        expires = datetime.fromisoformat(window["authorized_until"])
        now     = datetime.now(timezone.utc)

        if now <= expires:
            return True, window
        else:
            # Window has expired — clean it up silently
            os.remove(AUTH_WINDOW_FILE)
            log.info("  Maintenance window expired and was cleaned up.")
            return False, None
    except Exception as e:
        log.warning(f"  Could not read auth window: {e}")
        return False, None


def show_auth_status():
    """Print current authorization window status."""
    is_active, window = get_auth_window_status()
    log.info("=" * 60)
    log.info("FIM Agent — Maintenance Window Status")
    if is_active:
        from datetime import datetime as dt
        expires  = datetime.fromisoformat(window["authorized_until"])
        now      = datetime.now(timezone.utc)
        remaining = int((expires - now).total_seconds() / 60)
        log.info(f"  Status   : ACTIVE")
        log.info(f"  Reason   : {window.get('reason', 'N/A')}")
        log.info(f"  Expires  : {window['authorized_until']}")
        log.info(f"  Remaining: ~{remaining} minute(s)")
    else:
        log.info("  Status   : INACTIVE — all changes treated as violations")
    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# HASHING

def sha256(filepath):
    """Return SHA256 hex digest of a file. Returns None if file doesn't exist."""
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        log.warning(f"  Could not hash {filepath}: {e}")
        return None

# ─────────────────────────────────────────────────────────────────────────────
# BACKUP HELPERS

def backup_path(filepath):
    """Convert a file path to its backup path under BACKUP_DIR."""
    safe_name = filepath.replace("/", "_").lstrip("_")
    return os.path.join(BACKUP_DIR, safe_name)


def save_backup(filepath):
    """Copy a file to the backup directory."""
    try:
        dest = backup_path(filepath)
        shutil.copy2(filepath, dest)
        os.chmod(dest, 0o600)
        log.info(f"  Backup saved: {dest}")
        return True
    except Exception as e:
        log.warning(f"  Failed to back up {filepath}: {e}")
        return False


def restore_from_backup(filepath):
    """Restore a file from its backup."""
    src = backup_path(filepath)
    if not os.path.exists(src):
        log.error(f"  No backup found for {filepath} at {src}")
        return False
    try:
        shutil.copy2(src, filepath)
        log.info(f"  Restored {filepath} from backup.")
        return True
    except Exception as e:
        log.error(f"  Restore failed for {filepath}: {e}")
        return False

# ─────────────────────────────────────────────────────────────────────────────
# CREDENTIAL ROTATION

def generate_password(length=32):
    return secrets.token_urlsafe(length)


def save_rotated_credential(service, filepath, new_password, reason):
    """Persist the rotated credential locally and ship only redacted metadata."""
    ts = datetime.now(timezone.utc).isoformat()

    # Load existing credentials file
    creds = {}
    if os.path.exists(CREDS_FILE):
        try:
            with open(CREDS_FILE) as f:
                creds = json.load(f)
        except Exception:
            creds = {}

    creds[service] = {
        "service":    service,
        "filepath":   filepath,
        "password":   new_password,
        "rotated_at": ts,
        "reason":     reason
    }

    with open(CREDS_FILE, "w") as f:
        json.dump(creds, f, indent=2)
    os.chmod(CREDS_FILE, 0o600)
    log.info(f"  Credential saved to {CREDS_FILE}")

    # Ship metadata to ELK without leaking the rotated secret.
    write_event_log({
        "timestamp":        ts,
        "event_type":       "credential_rotation",
        "service":          service,
        "trigger":          "fim_tampering_detected",
        "file_tampered":    filepath,
        "credential_stored": True,
        "status":           "rotated_successfully"
    })


def rotate_redis(filepath):
    """Rotate Redis requirepass in redis.conf."""
    new_pass = generate_password()
    try:
        with open(filepath) as f:
            lines = f.readlines()

        new_lines = []
        found = False
        for line in lines:
            if line.strip().startswith("requirepass"):
                new_lines.append(f"requirepass {new_pass}\n")
                found = True
            else:
                new_lines.append(line)

        if not found:
            new_lines.append(f"\nrequirepass {new_pass}\n")

        with open(filepath, "w") as f:
            f.writelines(new_lines)

        save_rotated_credential("redis", filepath, new_pass, "FIM tamper detected")
        log.info(f"  Redis password rotated.")
        return True, new_pass
    except Exception as e:
        log.error(f"  Redis rotation failed: {e}")
        return False, None


def rotate_mariadb(filepath):
    """Rotate MariaDB root password via socket."""
    new_pass = generate_password()
    try:
        sql = f"ALTER USER '{MARIADB_USER}'@'localhost' IDENTIFIED BY '{new_pass}'; FLUSH PRIVILEGES;"
        result = subprocess.run(
            ["mysql", f"--socket={MARIADB_SOCKET}", "-u", MARIADB_USER, "-e", sql],
            capture_output=True, text=True
        )
        if result.returncode != 0:
            log.error(f"  MariaDB rotation failed: {result.stderr}")
            return False, None

        save_rotated_credential("mariadb", filepath, new_pass, "FIM tamper detected")
        log.info(f"  MariaDB root password rotated.")
        return True, new_pass
    except Exception as e:
        log.error(f"  MariaDB rotation failed: {e}")
        return False, None


def rotate_mosquitto(filepath):
    """Rotate Mosquitto MQTT user password via mosquitto_passwd."""
    new_pass = generate_password()
    try:
        result = subprocess.run(
            ["mosquitto_passwd", "-b", MOSQUITTO_PWFILE, MOSQUITTO_USER, new_pass],
            capture_output=True, text=True
        )
        if result.returncode != 0:
            log.error(f"  Mosquitto rotation failed: {result.stderr}")
            return False, None

        save_rotated_credential("mosquitto", filepath, new_pass, "FIM tamper detected")
        log.info(f"  Mosquitto password rotated.")
        return True, new_pass
    except Exception as e:
        log.error(f"  Mosquitto rotation failed: {e}")
        return False, None


def rotate_vsftpd(filepath):
    """Rotate vsftpd system user password via chpasswd."""
    new_pass = generate_password()
    try:
        proc = subprocess.run(
            ["chpasswd"],
            input=f"{VSFTPD_USER}:{new_pass}\n",
            capture_output=True, text=True
        )
        if proc.returncode != 0:
            log.error(f"  vsftpd rotation failed: {proc.stderr}")
            return False, None

        save_rotated_credential("vsftpd", filepath, new_pass, "FIM tamper detected")
        log.info(f"  vsftpd ({VSFTPD_USER}) password rotated.")
        return True, new_pass
    except Exception as e:
        log.error(f"  vsftpd rotation failed: {e}")
        return False, None


ROTATION_HANDLERS = {
    "redis":     rotate_redis,
    "mariadb":   rotate_mariadb,
    "mosquitto": rotate_mosquitto,
    "vsftpd":    rotate_vsftpd,
}

# ─────────────────────────────────────────────────────────────────────────────
# SERVICE RESTART

def restart_service(service_name):
    """Restart a systemd service."""
    if not service_name:
        return True
    try:
        result = subprocess.run(
            ["service", service_name, "restart"],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            log.info(f"  Service {service_name} restarted successfully.")
            return True
        else:
            log.warning(f"  Service {service_name} restart failed: {result.stderr}")
            return False
    except Exception as e:
        log.error(f"  Could not restart {service_name}: {e}")
        return False

# ─────────────────────────────────────────────────────────────────────────────
# CORE: INIT (baseline creation)

def init_baseline():
    """
    Create baseline hashes and backups for all monitored files.
    Run once at setup, or manually after a known-clean state.
    """
    log.info("=" * 60)
    log.info("FIM Agent — Initializing Baseline")
    log.info("=" * 60)

    baseline = {}
    ts = datetime.now(timezone.utc).isoformat()
    success = 0
    skipped = 0

    for filepath, config in MONITORED_FILES.items():
        if not os.path.exists(filepath):
            log.warning(f"  SKIP (not found): {filepath}")
            skipped += 1
            continue

        h = sha256(filepath)
        if not h:
            skipped += 1
            continue

        baseline[filepath] = {
            "hash":        h,
            "description": config["description"],
            "baselined_at": ts
        }

        save_backup(filepath)
        log.info(f"  Baselined: {filepath} → {h[:16]}...")
        success += 1

    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)
    os.chmod(BASELINE_FILE, 0o600)

    log.info(f"\nBaseline complete. {success} files baselined, {skipped} skipped.")
    log.info(f"Baseline saved to: {BASELINE_FILE}")
    log.info(f"Backups saved to:  {BACKUP_DIR}/")

# ─────────────────────────────────────────────────────────────────────────────
# CORE: CHECK (integrity verification + response)

def check_integrity():
    """
    Compare current file hashes against baseline.
    On violation: restore → rotate credentials → restart service → log → alert.
    """
    log.info("=" * 60)
    log.info("FIM Agent — Integrity Check")
    log.info("=" * 60)

    ensure_action_log()

    if not os.path.exists(BASELINE_FILE):
        log.error("No baseline found. Run --init first.")
        return

    with open(BASELINE_FILE) as f:
        baseline = json.load(f)

    violations = 0
    checked    = 0

    for filepath, config in MONITORED_FILES.items():
        if not os.path.exists(filepath):
            log.warning(f"  MISSING: {filepath} — file does not exist")

            write_event_log({
                "timestamp":    datetime.now(timezone.utc).isoformat(),
                "event_type":   "fim_file_missing",
                "filepath":     filepath,
                "description":  config["description"],
                "action":       "alert"
            })
            log_to_action_log(filepath, "alert — file missing", "escalated",
                              f"Monitored file missing: {filepath}")
            violations += 1
            continue

        if filepath not in baseline:
            log.warning(f"  NOT IN BASELINE: {filepath} — skipping")
            continue

        current_hash  = sha256(filepath)
        baseline_hash = baseline[filepath]["hash"]
        checked += 1

        if current_hash == baseline_hash:
            log.info(f"  OK: {filepath}")
            continue

        # ── VIOLATION DETECTED ───────────────────────────────────────────────
        log.warning(f"\n  !! TAMPER DETECTED: {filepath}")
        log.warning(f"     Expected : {baseline_hash[:32]}...")
        log.warning(f"     Got      : {current_hash[:32]}...")
        violations += 1

        ts = datetime.now(timezone.utc).isoformat()
        service        = config["service"]
        rotate_type    = config["rotate"]
        should_restart = config["restart"]

        # ── Check if inside authorized maintenance window ────────────────────
        is_authorized, window = get_auth_window_status()
        if is_authorized:
            log.info(f"  → Change is AUTHORIZED (window active until {window['authorized_until']})")
            log.info(f"  → Updating baseline silently for {filepath}")

            # Update baseline hash to new value — no restore, no rotation
            baseline[filepath]["hash"] = current_hash
            baseline[filepath]["last_authorized_change"] = ts
            with open(BASELINE_FILE, "w") as bf:
                json.dump(baseline, bf, indent=2)

            write_event_log({
                "timestamp":        ts,
                "event_type":       "fim_authorized_change",
                "filepath":         filepath,
                "description":      config["description"],
                "old_hash":         baseline_hash,
                "new_hash":         current_hash,
                "authorized_until": window["authorized_until"],
                "reason":           window.get("reason", "N/A"),
                "action":           "baseline_updated"
            })

            log_to_action_log(
                filepath,
                "authorized_change — baseline updated",
                "success",
                f"Change accepted within maintenance window. Window expires: {window['authorized_until']}. Reason: {window.get('reason', 'N/A')}"
            )
            log.info(f"  ✓ Baseline updated for {filepath}\n")
            continue

        # Step 1 — Restore from backup
        log.info(f"  → Restoring {filepath} from backup...")
        restore_ok = restore_from_backup(filepath)

        # Step 2 — Rotate credentials if applicable
        cred_rotated = False
        new_password = None
        if rotate_type and rotate_type in ROTATION_HANDLERS:
            log.info(f"  → Rotating credentials for {rotate_type}...")
            cred_rotated, new_password = ROTATION_HANDLERS[rotate_type](filepath)
        else:
            log.info(f"  → No credential rotation for {filepath} (alert only)")

        # Step 2b — Restore file ownership
        # shutil.copy2 and open(..., "w") both write as root.
        # Services like Redis require their config to be owned by their
        # service user — reset ownership explicitly before restarting.
        if restore_ok:
            restore_ownership(filepath)

        # Step 3 — Restart service
        restart_ok = True
        if should_restart and service:
            log.info(f"  → Restarting service {service}...")
            restart_ok = restart_service(service)

        # Step 4 — Log to action_log DB
        reason = (
            f"Hash mismatch detected. "
            f"Restore: {'ok' if restore_ok else 'FAILED'}. "
            f"Credential rotation: {'ok' if cred_rotated else ('N/A' if not rotate_type else 'FAILED')}. "
            f"Service restart: {'ok' if restart_ok else ('N/A' if not service else 'FAILED')}."
        )
        result = "success" if (restore_ok and restart_ok) else "failed"

        log_to_action_log(
            filepath,
            f"fim_restore + {'cred_rotation + ' if cred_rotated else ''}{'service_restart' if service else 'alert_only'}",
            result,
            reason
        )

        # Step 5 — Write structured ELK event
        write_event_log({
            "timestamp":         ts,
            "event_type":        "fim_violation",
            "filepath":          filepath,
            "description":       config["description"],
            "expected_hash":     baseline_hash,
            "found_hash":        current_hash,
            "restore":           "success" if restore_ok else "failed",
            "credential_rotation": "success" if cred_rotated else ("not_applicable" if not rotate_type else "failed"),
            "service_restarted": service if restart_ok and service else None,
            "result":            result
        })

        # Step 6 — Update baseline + backup to reflect post-response state
        # Critical: if credentials were rotated, the file now contains a new
        # password. Without updating the baseline, FIM would detect a mismatch
        # on every subsequent check and trigger an infinite violation loop.
        if restore_ok:
            post_hash = sha256(filepath)
            if post_hash:
                baseline[filepath]["hash"] = post_hash
                baseline[filepath]["last_violation_response"] = ts
                with open(BASELINE_FILE, "w") as bf:
                    json.dump(baseline, bf, indent=2)
                save_backup(filepath)
                log.info(f"  → Baseline + backup updated to post-response state.")

        log.info(f"  ✓ Response complete for {filepath}\n")

    log.info(f"\nCheck complete. {checked} files checked, {violations} violation(s) found.")
    log.info("=" * 60)

# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT

def main():
    parser = argparse.ArgumentParser(description="File Integrity Monitor + Credential Rotation")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init",      action="store_true", help="Create baseline hashes and backups")
    group.add_argument("--check",     action="store_true", help="Check integrity and respond to violations")
    group.add_argument("--authorize", action="store_true", help="Open a maintenance window (changes won't trigger violations)")
    group.add_argument("--revoke",    action="store_true", help="Close the maintenance window immediately")
    group.add_argument("--status",    action="store_true", help="Show current maintenance window status")

    parser.add_argument("--duration", type=int, default=30,
                        help="Maintenance window duration in minutes (default: 30, used with --authorize)")
    parser.add_argument("--reason", type=str, default="manual maintenance",
                        help="Reason for opening the maintenance window (used with --authorize)")

    args = parser.parse_args()

    ensure_action_log()

    if args.init:
        init_baseline()
    elif args.check:
        check_integrity()
    elif args.authorize:
        open_auth_window(duration_minutes=args.duration, reason=args.reason)
    elif args.revoke:
        revoke_auth_window()
    elif args.status:
        show_auth_status()


if __name__ == "__main__":
    main()

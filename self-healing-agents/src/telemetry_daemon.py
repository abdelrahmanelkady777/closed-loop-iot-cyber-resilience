#!/usr/bin/env python3
"""
telemetry_daemon.py — Lightweight Edge Telemetry Exporter for IoT Self-Healing Nodes

Purpose:
    Collect low-cost runtime telemetry from a Linux container/node and forward it to a
    centralized SOAR engine over SSH by uploading JSON batch files with SCP.

Design goals:
    - Lightweight and safe for resource-constrained IoT nodes
    - No heavy local analytics or ML inference
    - Local buffering when SOAR is unreachable
    - Batch delivery to reduce transfer overhead
    - No web server required on the SOAR side
    - Simple integration with a remote inbox directory monitored by SOAR

Default telemetry collected:
    - CPU usage percentage
    - Memory usage percentage
    - 1-minute load average
    - Process count
    - Top process CPU percentage
    - Top process memory percentage
    - Optional network interface byte counters

Suggested usage:
    python3 /opt/self_healing/telemetry_daemon.py --once \
      --remote-host 192.168.1.50 --remote-user soar --remote-dir /opt/soar/incoming

    python3 /opt/self_healing/telemetry_daemon.py --loop \
      --remote-host 192.168.1.50 --remote-user soar --remote-dir /opt/soar/incoming \
      --ssh-key /root/.ssh/id_ed25519

    python3 /opt/self_healing/telemetry_daemon.py --status
    python3 /opt/self_healing/telemetry_daemon.py --flush \
      --remote-host 192.168.1.50 --remote-user soar --remote-dir /opt/soar/incoming

Example cron fallback:
    * * * * * /usr/bin/python3 /opt/self_healing/telemetry_daemon.py --once \
      --remote-host 192.168.1.50 --remote-user soar --remote-dir /opt/soar/incoming \
      --ssh-key /root/.ssh/id_ed25519 >> /var/log/self_healing/telemetry_daemon.log 2>&1

Requirements:
    - Python 3.9+
    - Linux with /proc available
    - scp and ssh client installed on the edge node
    - Key-based SSH access from edge node to SOAR host
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shlex
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any

from config_loader import load_policy, positive_int

# -----------------------------------------------------------------------------
# CONFIG

BASE_DIR = "/opt/self_healing"
STATE_DIR = f"{BASE_DIR}/telemetry"
DB_PATH = f"{STATE_DIR}/telemetry.db"
LOG_PATH = "/var/log/self_healing/telemetry_daemon.log"
SPOOL_DIR = f"{STATE_DIR}/spool"
ARCHIVE_DIR = f"{STATE_DIR}/sent"
_POLICY = load_policy("telemetry")
DEFAULT_INTERVAL = positive_int(_POLICY["interval_seconds"], "telemetry.interval_seconds")
DEFAULT_BATCH_SIZE = positive_int(_POLICY["batch_size"], "telemetry.batch_size")
DEFAULT_TIMEOUT = positive_int(_POLICY["timeout_seconds"], "telemetry.timeout_seconds")
NODE_ID = os.getenv("NODE_ID", socket.gethostname())
CONTAINER_ID_FILE = "/etc/hostname"
ENABLE_NET = bool(_POLICY["enable_network_counters"])

# -----------------------------------------------------------------------------
# LOGGING

os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
os.makedirs(STATE_DIR, exist_ok=True)
os.makedirs(SPOOL_DIR, exist_ok=True)
os.makedirs(ARCHIVE_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_PATH),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("telemetry_daemon")

# -----------------------------------------------------------------------------
# DATA MODEL

@dataclass
class TelemetrySample:
    timestamp: str
    node_id: str
    container_id: str
    cpu_pct: float
    mem_pct: float
    load_1m: float
    process_count: int
    top_proc_cpu_pct: float
    top_proc_mem_pct: float
    net_rx_bytes: int | None = None
    net_tx_bytes: int | None = None


# -----------------------------------------------------------------------------
# DATABASE

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS telemetry_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            sent INTEGER NOT NULL DEFAULT 0,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            last_attempt_at TEXT,
            remote_filename TEXT
        )
        """
    )
    conn.commit()
    conn.close()


def enqueue_sample(sample: TelemetrySample) -> None:
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO telemetry_queue (timestamp, payload_json, sent)
        VALUES (?, ?, 0)
        """,
        (sample.timestamp, json.dumps(asdict(sample), separators=(",", ":"))),
    )
    conn.commit()
    conn.close()


def fetch_unsent(limit: int) -> list[sqlite3.Row]:
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT id, payload_json, attempts
        FROM telemetry_queue
        WHERE sent = 0
        ORDER BY id ASC
        LIMIT ?
        """,
        (limit,),
    )
    rows = cur.fetchall()
    conn.close()
    return rows


def mark_sent(row_ids: list[int], remote_filename: str) -> None:
    if not row_ids:
        return
    conn = get_db()
    cur = conn.cursor()
    placeholders = ",".join("?" for _ in row_ids)
    cur.execute(
        f"UPDATE telemetry_queue SET sent = 1, last_error = NULL, remote_filename = ? WHERE id IN ({placeholders})",
        [remote_filename, *row_ids],
    )
    conn.commit()
    conn.close()


def mark_failed(row_ids: list[int], error: str) -> None:
    if not row_ids:
        return
    conn = get_db()
    cur = conn.cursor()
    ts = utc_now()
    placeholders = ",".join("?" for _ in row_ids)
    cur.execute(
        f"""
        UPDATE telemetry_queue
        SET attempts = attempts + 1,
            last_error = ?,
            last_attempt_at = ?
        WHERE id IN ({placeholders})
        """,
        [error[:500], ts, *row_ids],
    )
    conn.commit()
    conn.close()


def queue_stats() -> dict[str, Any]:
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS c FROM telemetry_queue WHERE sent = 0")
    unsent = cur.fetchone()["c"]
    cur.execute("SELECT COUNT(*) AS c FROM telemetry_queue WHERE sent = 1")
    sent = cur.fetchone()["c"]
    cur.execute(
        "SELECT timestamp, attempts, last_error FROM telemetry_queue WHERE sent = 0 ORDER BY id ASC LIMIT 1"
    )
    oldest = cur.fetchone()
    conn.close()
    return {
        "unsent": unsent,
        "sent": sent,
        "oldest_unsent": dict(oldest) if oldest else None,
    }


# -----------------------------------------------------------------------------
# HELPERS

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def compact_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def read_container_id() -> str:
    try:
        with open(CONTAINER_ID_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return NODE_ID


def read_first_line(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.readline().strip()
    except Exception:
        return None


def shell_join(parts: list[str]) -> str:
    return " ".join(shlex.quote(p) for p in parts)


# -----------------------------------------------------------------------------
# TELEMETRY COLLECTION

def read_cpu_times() -> tuple[int, int]:
    line = read_first_line("/proc/stat")
    if not line or not line.startswith("cpu "):
        raise RuntimeError("Unable to read /proc/stat CPU line")

    fields = [int(x) for x in line.split()[1:]]
    total = sum(fields)
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    return total, idle


def sample_cpu_pct(sample_period: float = 0.2) -> float:
    total1, idle1 = read_cpu_times()
    time.sleep(sample_period)
    total2, idle2 = read_cpu_times()

    total_delta = total2 - total1
    idle_delta = idle2 - idle1
    if total_delta <= 0:
        return 0.0

    usage = 100.0 * (1.0 - (idle_delta / total_delta))
    return round(max(0.0, min(usage, 100.0)), 2)


def read_mem_pct() -> float:
    mem_total = None
    mem_available = None
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_available = int(line.split()[1])
            if mem_total is not None and mem_available is not None:
                break

    if not mem_total or mem_available is None:
        return 0.0

    used = mem_total - mem_available
    pct = (used / mem_total) * 100.0
    return round(max(0.0, min(pct, 100.0)), 2)


def read_load_1m() -> float:
    try:
        return round(os.getloadavg()[0], 2)
    except Exception:
        return 0.0


def read_process_count() -> int:
    try:
        return sum(1 for name in os.listdir("/proc") if name.isdigit())
    except Exception:
        return 0


def read_top_process_usage() -> tuple[float, float]:
    try:
        result = subprocess.run(
            ["ps", "-eo", "%cpu,%mem", "--no-headers"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if result.returncode != 0:
            return 0.0, 0.0

        max_cpu = 0.0
        max_mem = 0.0
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            try:
                cpu_val = float(parts[0])
                mem_val = float(parts[1])
                max_cpu = max(max_cpu, cpu_val)
                max_mem = max(max_mem, mem_val)
            except ValueError:
                continue
        return round(max_cpu, 2), round(max_mem, 2)
    except Exception:
        return 0.0, 0.0


def read_network_bytes(interface: str | None = None) -> tuple[int | None, int | None]:
    if not ENABLE_NET:
        return None, None

    try:
        rx_total = 0
        tx_total = 0
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            lines = f.readlines()[2:]
        for line in lines:
            name, stats = line.split(":", 1)
            name = name.strip()
            if interface and name != interface:
                continue
            values = stats.split()
            rx_total += int(values[0])
            tx_total += int(values[8])
        return rx_total, tx_total
    except Exception:
        return None, None


def collect_sample(net_interface: str | None = None) -> TelemetrySample:
    cpu_pct = sample_cpu_pct()
    mem_pct = read_mem_pct()
    load_1m = read_load_1m()
    process_count = read_process_count()
    top_cpu, top_mem = read_top_process_usage()
    rx_bytes, tx_bytes = read_network_bytes(net_interface)

    return TelemetrySample(
        timestamp=utc_now(),
        node_id=NODE_ID,
        container_id=read_container_id(),
        cpu_pct=cpu_pct,
        mem_pct=mem_pct,
        load_1m=load_1m,
        process_count=process_count,
        top_proc_cpu_pct=top_cpu,
        top_proc_mem_pct=top_mem,
        net_rx_bytes=rx_bytes,
        net_tx_bytes=tx_bytes,
    )


# -----------------------------------------------------------------------------
# SSH/SCP TRANSPORT

def build_ssh_base_cmd(ssh_port: int, ssh_key: str | None, strict_host_key: bool) -> list[str]:
    cmd = ["ssh", "-p", str(ssh_port)]
    if ssh_key:
        cmd.extend(["-i", ssh_key])
    if not strict_host_key:
        cmd.extend([
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
        ])
    cmd.extend([
        "-o", f"ConnectTimeout={DEFAULT_TIMEOUT}",
        "-o", "BatchMode=yes",
    ])
    return cmd


def build_scp_base_cmd(ssh_port: int, ssh_key: str | None, strict_host_key: bool) -> list[str]:
    cmd = ["scp", "-P", str(ssh_port)]
    if ssh_key:
        cmd.extend(["-i", ssh_key])
    if not strict_host_key:
        cmd.extend([
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
        ])
    cmd.extend([
        "-o", f"ConnectTimeout={DEFAULT_TIMEOUT}",
        "-o", "BatchMode=yes",
    ])
    return cmd


def ensure_remote_dir(remote_user: str, remote_host: str, remote_dir: str, ssh_port: int, ssh_key: str | None, strict_host_key: bool, timeout: int) -> None:
    ssh_cmd = build_ssh_base_cmd(ssh_port, ssh_key, strict_host_key)
    ssh_cmd.append(f"{remote_user}@{remote_host}")
    ssh_cmd.append(f"mkdir -p {shlex.quote(remote_dir)}")
    result = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "remote mkdir failed")


def build_batch_payload(rows: list[sqlite3.Row]) -> dict[str, Any]:
    return {
        "node_id": NODE_ID,
        "container_id": read_container_id(),
        "batch_size": len(rows),
        "sent_at": utc_now(),
        "samples": [json.loads(row["payload_json"]) for row in rows],
    }


def write_batch_file(payload: dict[str, Any]) -> tuple[str, str]:
    filename = f"telemetry_{NODE_ID}_{compact_ts()}_{int(time.time() * 1000)}.json"
    path = os.path.join(SPOOL_DIR, filename)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return path, filename


def archive_sent_file(local_path: str, filename: str) -> None:
    target = os.path.join(ARCHIVE_DIR, filename)
    try:
        os.replace(local_path, target)
    except Exception:
        try:
            os.remove(local_path)
        except Exception:
            pass


def scp_batch(local_path: str, filename: str, remote_user: str, remote_host: str, remote_dir: str, ssh_port: int, ssh_key: str | None, strict_host_key: bool, timeout: int) -> None:
    remote_target = f"{remote_user}@{remote_host}:{remote_dir.rstrip('/')}/{filename}"
    scp_cmd = build_scp_base_cmd(ssh_port, ssh_key, strict_host_key)
    scp_cmd.extend([local_path, remote_target])
    result = subprocess.run(scp_cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "scp upload failed")


def flush_queue(remote_host: str, remote_user: str, remote_dir: str, ssh_port: int, ssh_key: str | None, strict_host_key: bool, batch_size: int, timeout: int) -> int:
    rows = fetch_unsent(batch_size)
    if not rows:
        return 0

    row_ids = [int(row["id"]) for row in rows]
    payload = build_batch_payload(rows)
    local_path, filename = write_batch_file(payload)

    try:
        ensure_remote_dir(remote_user, remote_host, remote_dir, ssh_port, ssh_key, strict_host_key, timeout)
        scp_batch(local_path, filename, remote_user, remote_host, remote_dir, ssh_port, ssh_key, strict_host_key, timeout)
        mark_sent(row_ids, filename)
        archive_sent_file(local_path, filename)
        log.info("Uploaded %d telemetry sample(s) to %s:%s/%s", len(rows), remote_host, remote_dir, filename)
        return len(rows)
    except Exception as e:
        mark_failed(row_ids, str(e))
        log.warning("SOAR upload failed; kept %d sample(s) queued", len(rows))
        try:
            os.remove(local_path)
        except Exception:
            pass
        return 0


# -----------------------------------------------------------------------------
# MODES

def run_once(args: argparse.Namespace) -> None:
    sample = collect_sample(args.net_interface)
    enqueue_sample(sample)
    log.info(
        "Collected sample cpu=%.2f mem=%.2f load=%.2f procs=%d",
        sample.cpu_pct,
        sample.mem_pct,
        sample.load_1m,
        sample.process_count,
    )
    flush_queue(
        remote_host=args.remote_host,
        remote_user=args.remote_user,
        remote_dir=args.remote_dir,
        ssh_port=args.ssh_port,
        ssh_key=args.ssh_key,
        strict_host_key=args.strict_host_key,
        batch_size=args.batch_size,
        timeout=args.timeout,
    )


def run_loop(args: argparse.Namespace) -> None:
    log.info(
        "Starting telemetry daemon interval=%ss batch_size=%d target=%s@%s:%s",
        args.interval,
        args.batch_size,
        args.remote_user,
        args.remote_host,
        args.remote_dir,
    )
    while True:
        try:
            run_once(args)
        except Exception as e:
            log.error("Loop iteration failed: %s", e)
        time.sleep(args.interval)


def show_status() -> None:
    stats = queue_stats()
    print(json.dumps(stats, indent=2))


def flush_only(args: argparse.Namespace) -> None:
    delivered = 0
    while True:
        count = flush_queue(
            remote_host=args.remote_host,
            remote_user=args.remote_user,
            remote_dir=args.remote_dir,
            ssh_port=args.ssh_port,
            ssh_key=args.ssh_key,
            strict_host_key=args.strict_host_key,
            batch_size=args.batch_size,
            timeout=args.timeout,
        )
        if count == 0:
            break
        delivered += count
    log.info("Flush complete. Delivered %d sample(s)", delivered)


# -----------------------------------------------------------------------------
# CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lightweight edge telemetry exporter over SSH/SCP")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="Collect one sample and try to upload it")
    mode.add_argument("--loop", action="store_true", help="Run continuously")
    mode.add_argument("--status", action="store_true", help="Show queue status")
    mode.add_argument("--flush", action="store_true", help="Flush queued samples without collecting new data")

    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help=f"Loop interval in seconds (default: {DEFAULT_INTERVAL})")
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE, help=f"Batch size per upload (default: {DEFAULT_BATCH_SIZE})")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"SSH/SCP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--remote-host", help="SOAR host reachable over SSH")
    parser.add_argument("--remote-user", help="SSH username on SOAR host")
    parser.add_argument("--remote-dir", help="Remote directory to upload telemetry files into")
    parser.add_argument("--ssh-port", type=int, default=22, help="SSH port on SOAR host (default: 22)")
    parser.add_argument("--ssh-key", default=None, help="Path to SSH private key for key-based auth")
    parser.add_argument("--strict-host-key", action="store_true", help="Enable strict host key checking")
    parser.add_argument("--net-interface", default=None, help="Optional specific interface to read from /proc/net/dev")
    return parser


def validate_remote_args(args: argparse.Namespace) -> None:
    if args.status:
        return
    missing = [
        name for name in ("remote_host", "remote_user", "remote_dir")
        if getattr(args, name) in (None, "")
    ]
    if missing:
        raise SystemExit(f"Missing required remote argument(s): {', '.join(missing)}")


def main() -> int:
    init_db()
    parser = build_parser()
    args = parser.parse_args()
    validate_remote_args(args)

    if args.once:
        run_once(args)
    elif args.loop:
        run_loop(args)
    elif args.status:
        show_status()
    elif args.flush:
        flush_only(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

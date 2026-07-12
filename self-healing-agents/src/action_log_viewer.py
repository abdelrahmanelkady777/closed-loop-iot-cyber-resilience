#!/usr/bin/env python3
"""
action_log_viewer.py — Decision Engine Action Log Viewer
Part of the IoT Self-Healing Security System.

Generates a static HTML report from action_log in cve_cache.db.

Usage:
    python3 /opt/self_healing/action_log_viewer.py
    python3 /opt/self_healing/action_log_viewer.py --last 24
    python3 /opt/self_healing/action_log_viewer.py --out /tmp/report.html
"""

import sqlite3
import argparse
import os
from datetime import datetime, timezone, timedelta
from collections import defaultdict

DB_PATH     = "/opt/self_healing/cve_cache.db"
REPORT_PATH = "/var/log/self_healing/report.html"

SEVERITY_COLORS = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#f39c12",
    "LOW":      "#27ae60",
    "UNKNOWN":  "#95a5a6",
}

RESULT_COLORS = {
    "success":      "#27ae60",
    "dry_run_only": "#2980b9",
    "failed":       "#c0392b",
    "escalated":    "#8e44ad",
    "flagged":      "#e67e22",
    "skipped":      "#95a5a6",
    "rolled_back":  "#e74c3c",
}

ACTION_COLORS = {
    "iptables block": "#e67e22",
    "apt install":    "#27ae60",
    "alert_only":     "#3498db",
    "log_only":       "#95a5a6",
    "library_flag":   "#9b59b6",
    "escalated":      "#8e44ad",
}

# ─────────────────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def fetch_rows(hours=None):
    conn = get_db()
    cur = conn.cursor()
    if hours:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        cur.execute("SELECT * FROM action_log WHERE timestamp >= ? ORDER BY timestamp DESC", (cutoff,))
    else:
        cur.execute("SELECT * FROM action_log ORDER BY timestamp DESC")
    rows = cur.fetchall()
    conn.close()
    return rows


def summarize(rows):
    by_severity = defaultdict(int)
    by_action   = defaultdict(int)
    escalated   = []
    failed      = []

    for row in rows:
        by_severity[row["severity"]] += 1

        # Normalize action label for grouping
        action = row["action_taken"] or "unknown"
        if "iptables" in action:
            label = "iptables block"
        elif "apt install" in action:
            label = "apt install"
        elif action in ("alert_only", "log_only", "library_flag", "escalated"):
            label = action
        else:
            label = action[:40]
        by_action[label] += 1

        if row["result"] == "escalated":
            escalated.append(dict(row))
        if row["result"] == "failed":
            failed.append(dict(row))

    return dict(by_severity), dict(by_action), escalated, failed

# ─────────────────────────────────────────────────────────────────────────────
# HTML HELPERS

def badge(text, color):
    return f'<span style="background:{color};color:#fff;padding:2px 9px;border-radius:4px;font-size:12px;font-weight:600;">{text}</span>'


def severity_badge(sev):
    return badge(sev, SEVERITY_COLORS.get(sev, "#95a5a6"))


def result_badge(result):
    return badge(result, RESULT_COLORS.get(result, "#95a5a6"))


def bar_chart(data, color_map, title):
    if not data:
        return f"<h3>{title}</h3><p style='color:#aaa;font-size:13px;'>No data.</p>"
    max_val = max(data.values()) or 1
    bars = ""
    for key, val in sorted(data.items(), key=lambda x: -x[1]):
        pct = max(4, int((val / max_val) * 220))
        color = color_map.get(key, "#3498db")
        bars += f"""
        <div style="display:flex;align-items:center;margin-bottom:8px;">
            <div style="width:190px;font-size:13px;color:#34495e;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{key}</div>
            <div style="width:{pct}px;height:20px;background:{color};border-radius:3px;transition:width 0.3s;"></div>
            <div style="margin-left:10px;font-size:13px;font-weight:600;color:#555;">{val}</div>
        </div>"""
    return f"<h3 style='margin-bottom:14px;color:#2c3e50;font-size:15px;'>{title}</h3>{bars}"


def stat_card(number, label, color="#2E5496"):
    return f"""
    <div style="background:white;border-radius:10px;padding:22px 18px;text-align:center;box-shadow:0 2px 10px rgba(0,0,0,0.08);">
        <div style="font-size:38px;font-weight:700;color:{color};">{number}</div>
        <div style="font-size:13px;color:#7f8c8d;margin-top:4px;">{label}</div>
    </div>"""

# ─────────────────────────────────────────────────────────────────────────────
# REPORT BUILDER

def build_html(rows, hours=None, out_path=REPORT_PATH):
    now    = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    period = f"Last {hours} hours" if hours else "All time"

    by_severity, by_action, escalated, failed = summarize(rows)

    # ── stat cards
    cards = (
        stat_card(len(rows), "Total Decisions")
        + stat_card(by_severity.get("CRITICAL", 0), "Critical CVEs", "#c0392b")
        + stat_card(by_severity.get("HIGH", 0),     "High CVEs",     "#e67e22")
        + stat_card(len(escalated), "Escalated",    "#8e44ad")
        + stat_card(len(failed),    "Failed",       "#e74c3c")
    )

    # ── charts
    sev_chart    = bar_chart(by_severity, SEVERITY_COLORS, "Decisions by Severity")
    action_chart = bar_chart(by_action,   ACTION_COLORS,   "Decisions by Action Taken")

    # ── escalated table
    esc_rows = ""
    for e in escalated:
        esc_rows += f"""<tr>
            <td>{severity_badge(e['severity'])}</td>
            <td><code>{e['package']}</code></td>
            <td><code>{e['cve_id']}</code></td>
            <td style="font-size:12px;color:#555;">{e['reason'] or '—'}</td>
            <td style="text-align:center;">{e['attempt_count']}</td>
            <td style="font-size:11px;color:#aaa;">{(e['timestamp'] or '')[:19]}</td>
        </tr>"""
    if not esc_rows:
        esc_rows = "<tr><td colspan='6' style='color:#aaa;text-align:center;'>None</td></tr>"

    # ── failed table
    fail_rows = ""
    for f in failed:
        fail_rows += f"""<tr>
            <td>{severity_badge(f['severity'])}</td>
            <td><code>{f['package']}</code></td>
            <td><code>{f['cve_id']}</code></td>
            <td style="font-size:12px;">{f['action_taken'] or '—'}</td>
            <td style="font-size:12px;color:#555;">{f['reason'] or '—'}</td>
            <td style="font-size:11px;color:#aaa;">{(f['timestamp'] or '')[:19]}</td>
        </tr>"""
    if not fail_rows:
        fail_rows = "<tr><td colspan='6' style='color:#aaa;text-align:center;'>None</td></tr>"

    # ── full decision log
    full_rows = ""
    for row in rows:
        ts = (row["timestamp"] or "")[:19]
        full_rows += f"""<tr>
            <td style="font-size:11px;color:#aaa;">{ts}</td>
            <td>{severity_badge(row['severity'])}</td>
            <td><code>{row['package']}</code></td>
            <td><code>{row['cve_id']}</code></td>
            <td>{result_badge(row['result'])}</td>
            <td style="font-size:12px;">{row['action_taken'] or '—'}</td>
            <td style="font-size:11px;color:#777;">{row['reason'] or '—'}</td>
        </tr>"""
    if not full_rows:
        full_rows = "<tr><td colspan='7' style='color:#aaa;text-align:center;'>No entries.</td></tr>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Decision Engine Report</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0;}}
  body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f0f2f5;color:#2c3e50;}}
  .header{{background:linear-gradient(135deg,#1F3864,#2E5496);color:white;padding:30px 40px;}}
  .header h1{{font-size:24px;font-weight:700;margin-bottom:5px;}}
  .header p{{font-size:13px;opacity:0.75;}}
  .container{{max-width:1300px;margin:0 auto;padding:30px 40px;}}
  .stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:28px;}}
  .charts{{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:28px;}}
  .card{{background:white;border-radius:10px;padding:22px 24px;box-shadow:0 2px 10px rgba(0,0,0,0.07);}}
  h2{{font-size:16px;font-weight:700;margin:28px 0 12px;color:#2c3e50;border-left:4px solid #2E5496;padding-left:10px;}}
  table{{width:100%;border-collapse:collapse;background:white;border-radius:10px;overflow:hidden;box-shadow:0 2px 10px rgba(0,0,0,0.07);margin-bottom:24px;}}
  th{{background:#1F3864;color:white;padding:10px 14px;text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:0.5px;}}
  td{{padding:9px 14px;font-size:13px;border-bottom:1px solid #f0f2f5;vertical-align:top;}}
  tr:last-child td{{border-bottom:none;}}
  tr:hover td{{background:#fafbfc;}}
  code{{background:#eef0f3;padding:2px 6px;border-radius:3px;font-size:11px;}}
  .footer{{text-align:center;padding:20px;color:#bbb;font-size:12px;}}
  @media(max-width:768px){{.charts{{grid-template-columns:1fr;}}}}
</style>
</head>
<body>

<div class="header">
  <h1>IoT Self-Healing — Decision Engine Report</h1>
  <p>Generated: {now} &nbsp;|&nbsp; Period: {period} &nbsp;|&nbsp; {len(rows)} total decisions</p>
</div>

<div class="container">

  <div class="stats">{cards}</div>

  <div class="charts">
    <div class="card">{sev_chart}</div>
    <div class="card">{action_chart}</div>
  </div>

  <h2>⚠ Escalated — Manual Review Required ({len(escalated)})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Package</th><th>CVE</th><th>Reason</th><th>Attempts</th><th>Timestamp</th></tr></thead>
    <tbody>{esc_rows}</tbody>
  </table>

  <h2>✗ Failed Actions ({len(failed)})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Package</th><th>CVE</th><th>Action</th><th>Reason</th><th>Timestamp</th></tr></thead>
    <tbody>{fail_rows}</tbody>
  </table>

  <h2>Full Decision Log ({len(rows)} entries)</h2>
  <table>
    <thead><tr><th>Timestamp</th><th>Severity</th><th>Package</th><th>CVE</th><th>Result</th><th>Action</th><th>Reason</th></tr></thead>
    <tbody>{full_rows}</tbody>
  </table>

</div>

<div class="footer">IoT Self-Healing Security System &nbsp;|&nbsp; {now}</div>
</body>
</html>"""

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        f.write(html)

    print(f"Report saved to: {out_path}")


# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Action Log HTML Report Generator")
    parser.add_argument("--last", type=int, default=None, metavar="HOURS",
                        help="Show only entries from last N hours (default: all time)")
    parser.add_argument("--out", type=str, default=REPORT_PATH,
                        help=f"Output path for HTML report (default: {REPORT_PATH})")
    args = parser.parse_args()

    rows = fetch_rows(hours=args.last)
    if not rows:
        print("No entries found in action_log.")
        return

    build_html(rows, hours=args.last, out_path=args.out)


if __name__ == "__main__":
    main()

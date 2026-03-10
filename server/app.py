"""Oracle Health Check - Centralized Management Server

Manages Oracle DB targets, check profiles, scheduled monitoring,
and provides a web UI for viewing results.

All checks are executed remotely via SQL*Net from this server.
No installation required on Oracle DB servers.
"""

import asyncio
import json
import logging
import os
import smtplib
import sqlite3
import threading
import urllib.request
import urllib.error
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from checker import run_all_checks

app = FastAPI(title="Oracle Health Check Manager")

DB_PATH = Path(__file__).parent / "data" / "healthcheck.db"

_local = threading.local()
_executor = ThreadPoolExecutor(max_workers=4)
_running_targets: set[int] = set()

# --- Check Metadata (drives forms, parsing, and display) ---

CHECK_METADATA = OrderedDict([
    ("db_connection", {
        "label": "DB接続",
        "params": [],
    }),
    ("tablespace_usage", {
        "label": "テーブルスペース使用率",
        "params": [
            {"key": "warning_percent", "label": "Warning閾値 (%)", "default": 80, "min": 0, "max": 100},
            {"key": "critical_percent", "label": "Critical閾値 (%)", "default": 90, "min": 0, "max": 100},
        ],
    }),
    ("sessions", {
        "label": "セッション",
        "params": [
            {"key": "warning_percent", "label": "Warning閾値 (%)", "default": 75, "min": 0, "max": 100},
            {"key": "critical_percent", "label": "Critical閾値 (%)", "default": 90, "min": 0, "max": 100},
        ],
    }),
    ("alert_log", {
        "label": "アラートログ",
        "params": [
            {"key": "hours", "label": "チェック期間 (時間)", "default": 24, "min": 1, "max": 720},
            {"key": "max_errors", "label": "最大エラー表示数", "default": 50, "min": 1, "max": 500},
        ],
    }),
    ("lock_contention", {
        "label": "ロック競合",
        "params": [
            {"key": "warning_seconds", "label": "Warning閾値 (秒)", "default": 60, "min": 1, "max": 86400},
            {"key": "critical_seconds", "label": "Critical閾値 (秒)", "default": 300, "min": 1, "max": 86400},
        ],
    }),
    ("long_running_sql", {
        "label": "長時間SQL",
        "params": [
            {"key": "warning_seconds", "label": "Warning閾値 (秒)", "default": 3600, "min": 60, "max": 86400},
            {"key": "critical_seconds", "label": "Critical閾値 (秒)", "default": 7200, "min": 60, "max": 86400},
        ],
    }),
    ("rman_backup", {
        "label": "RMANバックアップ",
        "params": [
            {"key": "warning_hours", "label": "Warning閾値 (時間)", "default": 48, "min": 1, "max": 720},
            {"key": "critical_hours", "label": "Critical閾値 (時間)", "default": 72, "min": 1, "max": 720},
        ],
    }),
    ("invalid_objects", {
        "label": "無効オブジェクト",
        "params": [
            {"key": "warning_count", "label": "Warning閾値 (件数)", "default": 5, "min": 1, "max": 1000},
            {"key": "critical_count", "label": "Critical閾値 (件数)", "default": 20, "min": 1, "max": 1000},
        ],
    }),
    ("redo_log", {
        "label": "REDOログ",
        "params": [
            {"key": "max_switches_per_hour", "label": "最大スイッチ回数/時", "default": 20, "min": 1, "max": 1000},
        ],
    }),
    ("scheduler_jobs", {
        "label": "スケジューラジョブ",
        "params": [
            {"key": "hours", "label": "チェック期間 (時間)", "default": 24, "min": 1, "max": 720},
        ],
    }),
])

DEFAULT_CHECKS = {}
for _k, _m in CHECK_METADATA.items():
    _cfg = {"enabled": True}
    for _p in _m["params"]:
        _cfg[_p["key"]] = _p["default"]
    DEFAULT_CHECKS[_k] = _cfg


# --- Database ---

def get_db() -> sqlite3.Connection:
    if not hasattr(_local, "conn") or _local.conn is None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _local.conn = sqlite3.connect(str(DB_PATH))
        _local.conn.row_factory = sqlite3.Row
    return _local.conn


def init_db():
    db = get_db()

    db.execute("""
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            host TEXT NOT NULL,
            port INTEGER NOT NULL DEFAULT 1521,
            service_name TEXT NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            profile_id INTEGER,
            check_interval_minutes INTEGER NOT NULL DEFAULT 60,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_checked_at TEXT,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (profile_id) REFERENCES check_profiles(id)
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS check_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            checks_json TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now'))
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id INTEGER NOT NULL,
            target_name TEXT NOT NULL,
            oracle_host TEXT,
            service_name TEXT,
            profile_name TEXT,
            overall_status TEXT NOT NULL,
            report_json TEXT NOT NULL,
            reported_at TEXT NOT NULL,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (target_id) REFERENCES targets(id)
        )
    """)
    db.execute("CREATE INDEX IF NOT EXISTS idx_reports_target ON reports(target_id)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at DESC)")

    db.execute("""
        CREATE TABLE IF NOT EXISTS alert_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            smtp_enabled INTEGER NOT NULL DEFAULT 0,
            smtp_host TEXT NOT NULL DEFAULT '',
            smtp_port INTEGER NOT NULL DEFAULT 587,
            smtp_use_tls INTEGER NOT NULL DEFAULT 1,
            smtp_username TEXT NOT NULL DEFAULT '',
            smtp_password TEXT NOT NULL DEFAULT '',
            smtp_from_address TEXT NOT NULL DEFAULT '',
            smtp_to_addresses TEXT NOT NULL DEFAULT '',
            notify_on_warning INTEGER NOT NULL DEFAULT 1,
            notify_on_critical INTEGER NOT NULL DEFAULT 1,
            notify_on_recovery INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT DEFAULT (datetime('now'))
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS alert_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id INTEGER NOT NULL,
            target_name TEXT NOT NULL,
            report_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            message TEXT,
            sent_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (target_id) REFERENCES targets(id),
            FOREIGN KEY (report_id) REFERENCES reports(id)
        )
    """)
    db.execute("CREATE INDEX IF NOT EXISTS idx_alert_history_sent ON alert_history(sent_at DESC)")

    db.execute("""
        CREATE TABLE IF NOT EXISTS central_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER NOT NULL DEFAULT 0,
            central_url TEXT NOT NULL DEFAULT '',
            api_key TEXT NOT NULL DEFAULT '',
            site_name TEXT NOT NULL DEFAULT '',
            updated_at TEXT DEFAULT (datetime('now'))
        )
    """)

    # Insert default alert settings if not exists
    existing_alert = db.execute("SELECT id FROM alert_settings WHERE id = 1").fetchone()
    if not existing_alert:
        db.execute("INSERT INTO alert_settings (id) VALUES (1)")

    # Insert default central settings if not exists
    existing_central = db.execute("SELECT id FROM central_settings WHERE id = 1").fetchone()
    if not existing_central:
        db.execute("INSERT INTO central_settings (id) VALUES (1)")

    # Insert default profile if not exists
    existing = db.execute("SELECT id FROM check_profiles WHERE name = 'default'").fetchone()
    if not existing:
        db.execute(
            "INSERT INTO check_profiles (name, checks_json) VALUES (?, ?)",
            ("default", json.dumps(DEFAULT_CHECKS, ensure_ascii=False)),
        )

    db.commit()


logger = logging.getLogger("oracle_healthcheck")


# --- Central Report Forwarding ---

def _forward_report_to_central(db, target_name: str, oracle_host: str, service_name: str,
                                profile_name: str, overall_status: str,
                                report_json_str: str, reported_at: str):
    """Forward a report to the central management server."""
    settings = db.execute("SELECT * FROM central_settings WHERE id = 1").fetchone()
    if not settings or not settings["enabled"]:
        return

    central_url = settings["central_url"].rstrip("/")
    api_key = settings["api_key"]
    if not central_url or not api_key:
        return

    payload = json.dumps({
        "target_name": target_name,
        "oracle_host": oracle_host,
        "service_name": service_name,
        "profile_name": profile_name,
        "overall_status": overall_status,
        "report_json": report_json_str,
        "reported_at": reported_at,
    }, ensure_ascii=False).encode("utf-8")

    url = f"{central_url}/api/v1/reports"
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            logger.info(f"[Central] Report forwarded for {target_name}: {result}")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace") if e.fp else ""
        logger.error(f"[Central] HTTP {e.code} forwarding report for {target_name}: {body}")
    except Exception as e:
        logger.error(f"[Central] Failed to forward report for {target_name}: {e}")


# --- Alert Functions ---

def _send_alert_email(target_name: str, overall_status: str, checks: list, settings: dict, is_recovery: bool = False):
    """Send alert email via SMTP."""
    try:
        subject_prefix = "復旧" if is_recovery else overall_status
        subject = f"[Oracle Health Check] {subject_prefix}: {target_name}"

        # Build check results table
        rows_html = ""
        for c in checks:
            label = CHECK_METADATA.get(c["check"], {}).get("label", c["check"])
            color = _status_color(c["status"])
            rows_html += f'<tr><td>{label}</td><td style="color:{color};font-weight:bold;">{c["status"]}</td></tr>'

        body_html = f"""
        <html><body style="font-family:sans-serif;">
        <h2>Oracle Health Check {'復旧通知' if is_recovery else 'アラート'}</h2>
        <p><strong>ターゲット:</strong> {target_name}</p>
        <p><strong>全体ステータス:</strong> <span style="color:{_status_color(overall_status)};font-weight:bold;">{overall_status}</span></p>
        <table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;">
        <tr style="background:#f3f4f6;"><th>チェック項目</th><th>ステータス</th></tr>
        {rows_html}
        </table>
        </body></html>"""

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = settings["smtp_from_address"]
        msg["To"] = settings["smtp_to_addresses"]
        msg.attach(MIMEText(body_html, "html", "utf-8"))

        if settings["smtp_use_tls"]:
            server = smtplib.SMTP(settings["smtp_host"], settings["smtp_port"], timeout=10)
            server.starttls()
        else:
            server = smtplib.SMTP(settings["smtp_host"], settings["smtp_port"], timeout=10)

        if settings["smtp_username"]:
            server.login(settings["smtp_username"], settings["smtp_password"])

        to_list = [a.strip() for a in settings["smtp_to_addresses"].split(",") if a.strip()]
        server.sendmail(settings["smtp_from_address"], to_list, msg.as_string())
        server.quit()
        logger.info(f"Alert email sent for {target_name}: {subject}")
        return True
    except Exception as e:
        logger.error(f"Failed to send alert email for {target_name}: {e}")
        return False


def _process_alerts(db, target_id: int, target_name: str, report_id: int, report: dict):
    """Check if alerts should be sent based on status change."""
    settings = db.execute("SELECT * FROM alert_settings WHERE id = 1").fetchone()
    if not settings or not settings["smtp_enabled"]:
        return

    settings = dict(settings)
    current_status = report["overall_status"]

    # Get previous report status
    prev = db.execute(
        "SELECT overall_status FROM reports WHERE target_id = ? AND id != ? ORDER BY created_at DESC LIMIT 1",
        (target_id, report_id),
    ).fetchone()
    prev_status = prev["overall_status"] if prev else "OK"

    checks = report.get("checks", [])
    should_send = False
    is_recovery = False

    if current_status == "OK" and prev_status in ("WARNING", "CRITICAL"):
        if settings["notify_on_recovery"]:
            should_send = True
            is_recovery = True
    elif current_status == "WARNING" and prev_status != "WARNING":
        if settings["notify_on_warning"]:
            should_send = True
    elif current_status == "CRITICAL" and prev_status != "CRITICAL":
        if settings["notify_on_critical"]:
            should_send = True

    if should_send:
        status_label = "復旧 (OK)" if is_recovery else current_status
        message = f"{target_name}: {prev_status} → {status_label}"
        sent = _send_alert_email(target_name, current_status, checks, settings, is_recovery)
        if sent:
            db.execute(
                "INSERT INTO alert_history (target_id, target_name, report_id, status, message) VALUES (?, ?, ?, ?, ?)",
                (target_id, target_name, report_id, current_status, message),
            )
            db.commit()


# --- Background Scheduler ---

def _execute_check_for_target(target_dict: dict):
    """Run health check for a target. Executed in thread pool."""
    target_id = target_dict["id"]
    db = sqlite3.connect(str(DB_PATH))
    db.row_factory = sqlite3.Row

    try:
        checks_config = json.loads(target_dict["checks_json"]) if target_dict["checks_json"] else DEFAULT_CHECKS

        report = run_all_checks(
            target_dict["host"],
            target_dict["port"],
            target_dict["service_name"],
            target_dict["username"],
            target_dict["password"],
            checks_config,
        )
        report["target_id"] = target_id
        report["target_name"] = target_dict["name"]
        report["profile"] = target_dict["profile_name"]

        db.execute("""
            INSERT INTO reports (target_id, target_name, oracle_host, service_name,
                                 profile_name, overall_status, report_json, reported_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            target_id,
            target_dict["name"],
            target_dict["host"],
            target_dict["service_name"],
            target_dict["profile_name"],
            report["overall_status"],
            json.dumps(report, ensure_ascii=False),
            report["timestamp"],
        ))
        db.execute(
            "UPDATE targets SET last_checked_at = datetime('now') WHERE id = ?",
            (target_id,),
        )
        db.commit()

        report_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        _process_alerts(db, target_id, target_dict["name"], report_id, report)
        _forward_report_to_central(
            db, target_dict["name"], target_dict["host"], target_dict["service_name"],
            target_dict.get("profile_name", "default"), report["overall_status"],
            json.dumps(report, ensure_ascii=False), report["timestamp"],
        )

        print(f"[Scheduler] {target_dict['name']}: {report['overall_status']}")
    except Exception as e:
        print(f"[Scheduler] {target_dict['name']}: Error - {e}")
    finally:
        db.close()
        _running_targets.discard(target_id)


async def scheduler_loop():
    """Background task: periodically check due targets."""
    await asyncio.sleep(10)  # Initial delay
    while True:
        try:
            db = get_db()
            targets = db.execute("""
                SELECT t.id, t.name, t.host, t.port, t.service_name,
                       t.username, t.password, t.check_interval_minutes,
                       t.last_checked_at,
                       COALESCE(p.checks_json, :default_checks) AS checks_json,
                       COALESCE(p.name, 'default') AS profile_name
                FROM targets t
                LEFT JOIN check_profiles p ON t.profile_id = p.id
                WHERE t.enabled = 1
            """, {"default_checks": json.dumps(DEFAULT_CHECKS)}).fetchall()

            now = datetime.utcnow()
            for t in targets:
                target_id = t["id"]
                if target_id in _running_targets:
                    continue

                # Check if due
                last = t["last_checked_at"]
                if last:
                    last_dt = datetime.fromisoformat(last)
                    elapsed_min = (now - last_dt).total_seconds() / 60
                    if elapsed_min < t["check_interval_minutes"]:
                        continue

                _running_targets.add(target_id)
                _executor.submit(_execute_check_for_target, dict(t))

        except Exception as e:
            print(f"[Scheduler] Error: {e}")

        await asyncio.sleep(60)


@app.on_event("startup")
def startup():
    init_db()
    asyncio.get_event_loop().create_task(scheduler_loop())


# --- Manual Check ---

@app.post("/targets/{target_id}/check")
async def run_check_now(target_id: int):
    """Trigger a manual health check for a target."""
    db = get_db()
    default_json = json.dumps(DEFAULT_CHECKS)
    t = db.execute("""
        SELECT t.id, t.name, t.host, t.port, t.service_name,
               t.username, t.password,
               COALESCE(p.checks_json, ?) AS checks_json,
               COALESCE(p.name, 'default') AS profile_name
        FROM targets t
        LEFT JOIN check_profiles p ON t.profile_id = p.id
        WHERE t.id = ?
    """, (default_json, target_id)).fetchone()

    if not t:
        raise HTTPException(status_code=404, detail="Target not found")

    target_dict = dict(t)
    checks_config = json.loads(target_dict["checks_json"]) if target_dict["checks_json"] else DEFAULT_CHECKS

    report = await asyncio.get_event_loop().run_in_executor(
        _executor,
        run_all_checks,
        target_dict["host"],
        target_dict["port"],
        target_dict["service_name"],
        target_dict["username"],
        target_dict["password"],
        checks_config,
    )
    report["target_id"] = target_id
    report["target_name"] = target_dict["name"]
    report["profile"] = target_dict["profile_name"]

    db.execute("""
        INSERT INTO reports (target_id, target_name, oracle_host, service_name,
                             profile_name, overall_status, report_json, reported_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        target_id,
        target_dict["name"],
        target_dict["host"],
        target_dict["service_name"],
        target_dict["profile_name"],
        report["overall_status"],
        json.dumps(report, ensure_ascii=False),
        report["timestamp"],
    ))
    db.execute("UPDATE targets SET last_checked_at = datetime('now') WHERE id = ?", (target_id,))
    db.commit()

    report_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    _process_alerts(db, target_id, target_dict["name"], report_id, report)
    _forward_report_to_central(
        db, target_dict["name"], target_dict["host"], target_dict["service_name"],
        target_dict["profile_name"], report["overall_status"],
        json.dumps(report, ensure_ascii=False), report["timestamp"],
    )

    return RedirectResponse(f"/report/{report_id}", status_code=303)


# --- CSS & Layout ---

_CSS = """
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f9fafb; color: #1f2937; }
.container { max-width: 1200px; margin: 0 auto; padding: 20px; }
h1 { margin-bottom: 8px; }
h2 { margin: 24px 0 12px; color: #374151; }
nav { margin-bottom: 20px; display: flex; gap: 16px; border-bottom: 1px solid #e5e7eb; padding-bottom: 12px; }
nav a { color: #2563eb; text-decoration: none; font-weight: 500; }
nav a:hover { text-decoration: underline; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 16px; }
table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
th, td { padding: 10px 14px; text-align: left; border-bottom: 1px solid #e5e7eb; }
th { background: #f3f4f6; font-weight: 600; }
a { color: #2563eb; text-decoration: none; }
a:hover { text-decoration: underline; }
.badge { color: white; padding: 2px 8px; border-radius: 8px; font-size: 0.85em; font-weight: 600; display: inline-block; }
.card { border: 1px solid #e5e7eb; border-radius: 8px; padding: 16px; background: white; margin-bottom: 12px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
.btn { display: inline-block; padding: 6px 16px; border-radius: 6px; font-size: 0.9em; cursor: pointer;
       border: 1px solid #d1d5db; background: white; color: #374151; text-decoration: none; }
.btn:hover { background: #f3f4f6; }
.btn-primary { background: #2563eb; color: white; border-color: #2563eb; }
.btn-primary:hover { background: #1d4ed8; }
.btn-success { background: #16a34a; color: white; border-color: #16a34a; }
.btn-success:hover { background: #15803d; }
.btn-danger { background: #ef4444; color: white; border-color: #ef4444; }
.btn-danger:hover { background: #dc2626; }
input, select, textarea { padding: 6px 10px; border: 1px solid #d1d5db; border-radius: 6px; font-size: 0.9em; }
fieldset { border: 1px solid #e5e7eb; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
legend { font-weight: 600; padding: 0 8px; }
.field { margin-bottom: 12px; }
.field label { display: block; font-size: 0.85em; color: #6b7280; margin-bottom: 4px; }
.check-item { display: flex; align-items: center; gap: 8px; padding: 8px 0; border-bottom: 1px solid #f3f4f6; }
.check-item label { font-weight: 500; min-width: 160px; }
.param { font-size: 0.85em; color: #6b7280; }
.actions { display: flex; gap: 8px; flex-wrap: wrap; }
.matrix-wrap { overflow-x: auto; margin-bottom: 24px; }
.matrix-table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); font-size: 0.85em; }
.matrix-table th, .matrix-table td { padding: 8px 10px; text-align: center; border-bottom: 1px solid #e5e7eb; white-space: nowrap; }
.matrix-table th { background: #f3f4f6; font-weight: 600; font-size: 0.8em; }
.matrix-table td:first-child, .matrix-table th:first-child { text-align: left; }
.matrix-table .badge { font-size: 0.75em; padding: 2px 6px; }
"""

_NAV = """<nav>
    <a href="/">ダッシュボード</a>
    <a href="/targets">監視ターゲット</a>
    <a href="/profiles">チェックプロファイル</a>
    <a href="/alerts">アラート</a>
    <a href="/central/settings">中央連携</a>
</nav>"""


def _status_color(s):
    return {"OK": "#22c55e", "WARNING": "#f59e0b", "CRITICAL": "#ef4444"}.get(s, "#9ca3af")

def _status_bg(s):
    return {"OK": "#f0fdf4", "WARNING": "#fffbeb", "CRITICAL": "#fef2f2"}.get(s, "#f9fafb")


def _page(title, body):
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title><style>{_CSS}</style></head>
<body><div class="container">{_NAV}{body}</div></body></html>"""


# --- Dashboard ---

@app.get("/", response_class=HTMLResponse)
async def dashboard():
    db = get_db()

    # Latest report per target
    targets = db.execute("""
        SELECT t.id, t.name, t.host, t.service_name, t.enabled,
               t.check_interval_minutes, t.last_checked_at,
               COALESCE(p.name, 'default') AS profile_name
        FROM targets t
        LEFT JOIN check_profiles p ON t.profile_id = p.id
        ORDER BY t.name
    """).fetchall()

    latest_reports = {}
    latest_checks = {}  # target_id -> {check_name: status}
    for t in targets:
        r = db.execute(
            "SELECT id, overall_status, reported_at, report_json FROM reports WHERE target_id = ? ORDER BY created_at DESC LIMIT 1",
            (t["id"],),
        ).fetchone()
        if r:
            latest_reports[t["id"]] = dict(r)
            try:
                rpt = json.loads(r["report_json"])
                latest_checks[t["id"]] = {c["check"]: c["status"] for c in rpt.get("checks", [])}
            except (json.JSONDecodeError, KeyError):
                latest_checks[t["id"]] = {}

    # Build matrix table
    matrix_header = '<th>ターゲット</th><th>全体</th>'
    for ck, meta in CHECK_METADATA.items():
        matrix_header += f'<th>{meta["label"]}</th>'

    matrix_rows = ""
    for t in targets:
        lr = latest_reports.get(t["id"])
        cs = latest_checks.get(t["id"], {})
        overall = lr["overall_status"] if lr else "-"
        overall_color = _status_color(overall) if lr else "#9ca3af"
        report_link = f'/report/{lr["id"]}' if lr else "#"

        matrix_rows += f'<tr><td><a href="{report_link}">{t["name"]}</a></td>'
        matrix_rows += f'<td><span class="badge" style="background:{overall_color};">{overall}</span></td>'
        for ck in CHECK_METADATA:
            st = cs.get(ck)
            if st:
                short = {"OK": "OK", "WARNING": "WARN", "CRITICAL": "CRIT"}.get(st, st)
                matrix_rows += f'<td><span class="badge" style="background:{_status_color(st)};">{short}</span></td>'
            else:
                matrix_rows += '<td><span class="badge" style="background:#d1d5db;">-</span></td>'
        matrix_rows += '</tr>'

    matrix_html = f"""
    <h2>ステータスマトリクス</h2>
    <div class="matrix-wrap">
    <table class="matrix-table">
    <thead><tr>{matrix_header}</tr></thead>
    <tbody>{matrix_rows if matrix_rows else '<tr><td colspan="{len(CHECK_METADATA)+2}" style="color:#9ca3af;">ターゲットが登録されていません</td></tr>'}</tbody>
    </table>
    </div>"""

    cards = ""
    for t in targets:
        lr = latest_reports.get(t["id"])
        status = lr["overall_status"] if lr else "N/A"
        reported = lr["reported_at"][:19] if lr else "未実行"
        report_link = f'<a href="/report/{lr["id"]}" style="font-size:0.85em;">最新レポート</a>' if lr else ""
        enabled_badge = "" if t["enabled"] else '<span class="badge" style="background:#9ca3af;">停止中</span>'

        cards += f"""
        <div style="border:1px solid #e5e7eb; border-radius:8px; padding:16px; background:{_status_bg(status)};">
            <div style="display:flex; justify-content:space-between; align-items:center;">
                <h3 style="margin:0;">{t['name']}</h3>
                <div style="display:flex; gap:6px;">
                    {enabled_badge}
                    <span class="badge" style="background:{_status_color(status)};">{status}</span>
                </div>
            </div>
            <p style="margin:8px 0 4px; color:#6b7280; font-size:0.9em;">
                {t['host']}/{t['service_name']}<br>
                プロファイル: <strong>{t['profile_name']}</strong> |
                間隔: {t['check_interval_minutes']}分<br>
                最終チェック: {reported}
            </p>
            <div class="actions" style="margin-top:8px;">
                {report_link}
                <form method="POST" action="/targets/{t['id']}/check" style="display:inline;">
                    <button type="submit" class="btn btn-success" style="font-size:0.8em; padding:3px 10px;">今すぐチェック</button>
                </form>
            </div>
        </div>"""

    recent = db.execute(
        "SELECT id, target_name, oracle_host, service_name, overall_status, reported_at "
        "FROM reports ORDER BY created_at DESC LIMIT 20"
    ).fetchall()

    recent_rows = ""
    for r in recent:
        recent_rows += f"""
        <tr>
            <td><a href="/report/{r['id']}">{r['id']}</a></td>
            <td>{r['target_name']}</td>
            <td>{r['oracle_host']}/{r['service_name']}</td>
            <td><span class="badge" style="background:{_status_color(r['overall_status'])};">{r['overall_status']}</span></td>
            <td>{r['reported_at'][:19]}</td>
        </tr>"""

    body = f"""
    <h1>Oracle Health Check ダッシュボード</h1>
    {matrix_html}
    <h2>監視ターゲット</h2>
    <div class="grid">{cards if cards else '<p style="color:#9ca3af;">ターゲットが登録されていません。<a href="/targets">ターゲットを追加</a></p>'}</div>
    <h2>最近のレポート</h2>
    <table>
    <thead><tr><th>ID</th><th>ターゲット</th><th>データベース</th><th>ステータス</th><th>実行日時</th></tr></thead>
    <tbody>{recent_rows if recent_rows else '<tr><td colspan="5" style="color:#9ca3af;">レポートはまだありません</td></tr>'}</tbody>
    </table>"""

    return _page("Oracle Health Check", body)


# --- Report Detail ---

@app.get("/report/{report_id}", response_class=HTMLResponse)
async def report_detail(report_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Report not found")

    report = json.loads(row["report_json"])
    checks_html = ""
    for check in report.get("checks", []):
        details_json = json.dumps(check.get("details", {}), indent=2, ensure_ascii=False)
        label = CHECK_METADATA.get(check["check"], {}).get("label", check["check"])
        checks_html += f"""
        <div class="card">
            <div style="display:flex; justify-content:space-between; align-items:center;">
                <h3 style="margin:0;">{label}</h3>
                <span class="badge" style="background:{_status_color(check['status'])};">{check['status']}</span>
            </div>
            <pre style="margin-top:12px; background:#f9fafb; padding:12px; border-radius:6px;
                        overflow-x:auto; font-size:0.85em; white-space:pre-wrap;">{details_json}</pre>
        </div>"""

    body = f"""
    <p><a href="/">ダッシュボードに戻る</a></p>
    <h1 style="margin:12px 0;">レポート #{report_id}</h1>
    <p style="color:#6b7280; margin-bottom:20px;">
        ターゲット: <strong>{row['target_name']}</strong> |
        DB: <strong>{row['oracle_host']}/{row['service_name']}</strong> |
        プロファイル: <strong>{row['profile_name'] or 'default'}</strong> |
        ステータス: <span class="badge" style="background:{_status_color(row['overall_status'])};">{row['overall_status']}</span> |
        実行: {row['reported_at'][:19]}
    </p>
    {checks_html}"""

    return _page(f"レポート #{report_id}", body)


# --- Target Management ---

@app.get("/targets", response_class=HTMLResponse)
async def targets_page():
    db = get_db()
    targets = db.execute("""
        SELECT t.*, COALESCE(p.name, 'default') AS profile_name
        FROM targets t
        LEFT JOIN check_profiles p ON t.profile_id = p.id
        ORDER BY t.name
    """).fetchall()

    profiles = db.execute("SELECT id, name FROM check_profiles ORDER BY name").fetchall()
    profile_options = "".join(
        f'<option value="{p["id"]}">{p["name"]}</option>' for p in profiles
    )

    rows = ""
    for t in targets:
        enabled_text = "有効" if t["enabled"] else "停止"
        enabled_color = "#22c55e" if t["enabled"] else "#9ca3af"
        rows += f"""
        <tr>
            <td>{t['name']}</td>
            <td>{t['host']}:{t['port']}/{t['service_name']}</td>
            <td>{t['username']}</td>
            <td>{t['profile_name']}</td>
            <td>{t['check_interval_minutes']}分</td>
            <td><span class="badge" style="background:{enabled_color};">{enabled_text}</span></td>
            <td>{(t['last_checked_at'] or '-')[:19]}</td>
            <td class="actions">
                <a href="/targets/{t['id']}/edit" class="btn" style="font-size:0.8em; padding:3px 10px;">編集</a>
                <form method="POST" action="/targets/{t['id']}/delete" style="display:inline;"
                      onsubmit="return confirm('削除してよろしいですか？');">
                    <button type="submit" class="btn btn-danger" style="font-size:0.8em; padding:3px 10px;">削除</button>
                </form>
            </td>
        </tr>"""

    body = f"""
    <h1>監視ターゲット</h1>
    <p style="color:#6b7280; margin-bottom:16px;">
        Oracle DBの接続先を管理します。管理サーバーからSQL*Netでリモート接続します。
    </p>

    <div style="margin-bottom:24px;">
        <a href="/targets/new" class="btn btn-primary">新規ターゲット追加</a>
    </div>

    <table>
    <thead><tr><th>名前</th><th>接続先</th><th>ユーザー</th><th>プロファイル</th><th>間隔</th><th>状態</th><th>最終チェック</th><th></th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="8" style="color:#9ca3af;">ターゲットが登録されていません</td></tr>'}</tbody>
    </table>"""

    return _page("監視ターゲット", body)


def _target_form_html(target, title):
    """Generate the add/edit target form."""
    db = get_db()
    profiles = db.execute("SELECT id, name FROM check_profiles ORDER BY name").fetchall()

    is_edit = target is not None
    action = f"/targets/{target['id']}/save" if is_edit else "/targets/create"

    t = dict(target) if is_edit else {
        "name": "", "host": "", "port": 1521, "service_name": "",
        "username": "", "password": "", "profile_id": None,
        "check_interval_minutes": 60, "enabled": 1,
    }

    profile_options = '<option value="">default</option>'
    for p in profiles:
        selected = "selected" if t.get("profile_id") == p["id"] else ""
        profile_options += f'<option value="{p["id"]}" {selected}>{p["name"]}</option>'

    enabled_checked = "checked" if t.get("enabled", 1) else ""
    password_note = "（変更しない場合は空欄）" if is_edit else ""

    return _page(title, f"""
    <h1>{title}</h1>
    <form method="POST" action="{action}" style="max-width:600px;">

    <div class="field">
        <label>ターゲット名</label>
        <input type="text" name="name" value="{t['name']}" required style="width:100%;">
    </div>

    <div class="field">
        <label>ホスト</label>
        <input type="text" name="host" value="{t['host']}" required style="width:100%;"
               placeholder="192.168.1.100">
    </div>

    <div class="field">
        <label>ポート</label>
        <input type="number" name="port" value="{t['port']}" required style="width:120px;">
    </div>

    <div class="field">
        <label>サービス名</label>
        <input type="text" name="service_name" value="{t['service_name']}" required style="width:100%;"
               placeholder="ORCL">
    </div>

    <div class="field">
        <label>ユーザー名</label>
        <input type="text" name="username" value="{t['username']}" required style="width:100%;"
               placeholder="system">
    </div>

    <div class="field">
        <label>パスワード {password_note}</label>
        <input type="password" name="password" style="width:100%;"
               {"" if is_edit else "required"}>
    </div>

    <div class="field">
        <label>チェックプロファイル</label>
        <select name="profile_id">{profile_options}</select>
    </div>

    <div class="field">
        <label>チェック間隔 (分)</label>
        <input type="number" name="check_interval_minutes" value="{t['check_interval_minutes']}"
               min="1" max="1440" style="width:120px;">
    </div>

    <div class="field">
        <label><input type="checkbox" name="enabled" {enabled_checked}> 有効</label>
    </div>

    <div class="actions">
        <button type="submit" class="btn btn-primary">保存</button>
        <a href="/targets" class="btn">キャンセル</a>
    </div>
    </form>""")


@app.get("/targets/new", response_class=HTMLResponse)
async def new_target_page():
    return _target_form_html(None, "新規ターゲット追加")


@app.get("/targets/{target_id}/edit", response_class=HTMLResponse)
async def edit_target_page(target_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Target not found")
    return _target_form_html(row, f"ターゲット編集: {row['name']}")


@app.post("/targets/create")
async def create_target_form(request: Request):
    form = dict(await request.form())
    db = get_db()
    profile_id = int(form["profile_id"]) if form.get("profile_id") else None

    try:
        db.execute("""
            INSERT INTO targets (name, host, port, service_name, username, password,
                                 profile_id, check_interval_minutes, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            form["name"].strip(),
            form["host"].strip(),
            int(form.get("port", 1521)),
            form["service_name"].strip(),
            form["username"].strip(),
            form["password"],
            profile_id,
            int(form.get("check_interval_minutes", 60)),
            1 if "enabled" in form else 0,
        ))
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Target name already exists")

    return RedirectResponse("/targets", status_code=303)


@app.post("/targets/{target_id}/save")
async def save_target_form(target_id: int, request: Request):
    form = dict(await request.form())
    db = get_db()
    row = db.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Target not found")

    password = form["password"] if form.get("password") else row["password"]
    profile_id = int(form["profile_id"]) if form.get("profile_id") else None

    db.execute("""
        UPDATE targets SET name=?, host=?, port=?, service_name=?, username=?, password=?,
               profile_id=?, check_interval_minutes=?, enabled=?, updated_at=datetime('now')
        WHERE id = ?
    """, (
        form["name"].strip(),
        form["host"].strip(),
        int(form.get("port", 1521)),
        form["service_name"].strip(),
        form["username"].strip(),
        password,
        profile_id,
        int(form.get("check_interval_minutes", 60)),
        1 if "enabled" in form else 0,
        target_id,
    ))
    db.commit()

    return RedirectResponse("/targets", status_code=303)


@app.post("/targets/{target_id}/delete")
async def delete_target_form(target_id: int):
    db = get_db()
    db.execute("DELETE FROM reports WHERE target_id = ?", (target_id,))
    db.execute("DELETE FROM targets WHERE id = ?", (target_id,))
    db.commit()
    return RedirectResponse("/targets", status_code=303)


# --- Profile Management ---

def _parse_profile_form(form: dict) -> tuple[str, dict]:
    """Parse check profile form data using CHECK_METADATA."""
    name = form.get("name", "").strip()
    checks = {}
    for check_key, meta in CHECK_METADATA.items():
        cfg = {"enabled": f"{check_key}__enabled" in form}
        for p in meta["params"]:
            form_key = f"{check_key}__{p['key']}"
            cfg[p["key"]] = int(form.get(form_key, p["default"]))
        checks[check_key] = cfg
    return name, checks


def _build_check_fieldsets(checks: dict) -> str:
    """Generate fieldset HTML for each check type."""
    html = ""
    for check_key, meta in CHECK_METADATA.items():
        cfg = checks.get(check_key, {})
        enabled = "checked" if cfg.get("enabled", False) else ""

        params_html = ""
        for p in meta["params"]:
            val = cfg.get(p["key"], p["default"])
            params_html += f"""
            <div class="field" style="margin-top:8px;">
                <label>{p['label']}</label>
                <input type="number" name="{check_key}__{p['key']}" value="{val}"
                       min="{p.get('min', 0)}" max="{p.get('max', 99999)}" style="width:120px;">
            </div>"""

        html += f"""
        <fieldset>
            <legend>{meta['label']}</legend>
            <label><input type="checkbox" name="{check_key}__enabled" {enabled}> 有効</label>
            {params_html}
        </fieldset>"""

    return html


@app.get("/profiles", response_class=HTMLResponse)
async def profiles_page():
    db = get_db()
    profiles = db.execute(
        "SELECT id, name, checks_json, version, updated_at FROM check_profiles ORDER BY name"
    ).fetchall()

    profile_cards = ""
    for p in profiles:
        checks = json.loads(p["checks_json"])

        check_items = ""
        for check_key, meta in CHECK_METADATA.items():
            cfg = checks.get(check_key, {})
            enabled = cfg.get("enabled", False)
            icon = "ON" if enabled else "OFF"
            color = "#22c55e" if enabled else "#9ca3af"

            params_parts = []
            for pm in meta["params"]:
                if enabled and pm["key"] in cfg:
                    params_parts.append(f'{pm["label"]}: {cfg[pm["key"]]}')
            params_text = " / ".join(params_parts)

            check_items += f"""
            <div class="check-item">
                <span class="badge" style="background:{color}; min-width:32px; text-align:center;">{icon}</span>
                <label>{meta['label']}</label>
                <span class="param">{params_text}</span>
            </div>"""

        # Targets using this profile
        assigned = db.execute(
            "SELECT name FROM targets WHERE profile_id = ? ORDER BY name", (p["id"],)
        ).fetchall()
        target_list = ", ".join(a["name"] for a in assigned) if assigned else "<em style='color:#9ca3af;'>未割当</em>"

        profile_cards += f"""
        <div class="card">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                <h3>{p['name']} <span style="font-size:0.75em; color:#9ca3af;">v{p['version']}</span></h3>
                <a href="/profiles/{p['id']}/edit" class="btn">編集</a>
            </div>
            {check_items}
            <p style="margin-top:12px; font-size:0.85em; color:#6b7280;">使用ターゲット: {target_list}</p>
            <p style="font-size:0.8em; color:#9ca3af;">更新: {p['updated_at']}</p>
        </div>"""

    body = f"""
    <h1>チェックプロファイル</h1>
    <p style="color:#6b7280; margin-bottom:16px;">
        チェック項目と閾値を管理します。プロファイルを更新すると、次回チェック時に全ターゲットに自動反映されます。
    </p>
    <div style="margin-bottom:24px;">
        <a href="/profiles/new" class="btn btn-primary">新規プロファイル</a>
    </div>
    {profile_cards}"""

    return _page("チェックプロファイル", body)


@app.get("/profiles/new", response_class=HTMLResponse)
async def new_profile_page():
    fieldsets = _build_check_fieldsets(DEFAULT_CHECKS)
    body = f"""
    <h1>新規プロファイル</h1>
    <form method="POST" action="/profiles/create" style="max-width:600px;">
    <div class="field">
        <label>プロファイル名</label>
        <input type="text" name="name" required style="width:100%;">
    </div>
    {fieldsets}
    <div class="actions">
        <button type="submit" class="btn btn-primary">保存</button>
        <a href="/profiles" class="btn">キャンセル</a>
    </div>
    </form>"""
    return _page("新規プロファイル", body)


@app.get("/profiles/{profile_id}/edit", response_class=HTMLResponse)
async def edit_profile_page(profile_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM check_profiles WHERE id = ?", (profile_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Profile not found")

    checks = json.loads(row["checks_json"])
    fieldsets = _build_check_fieldsets(checks)
    readonly = "readonly" if row["name"] == "default" else ""

    body = f"""
    <h1>プロファイル編集: {row['name']}</h1>
    <form method="POST" action="/profiles/{profile_id}/save" style="max-width:600px;">
    <div class="field">
        <label>プロファイル名</label>
        <input type="text" name="name" value="{row['name']}" required style="width:100%;" {readonly}>
    </div>
    {fieldsets}
    <div class="actions">
        <button type="submit" class="btn btn-primary">保存</button>
        <a href="/profiles" class="btn">キャンセル</a>
        {"" if row['name'] == 'default' else f'<form method="POST" action="/profiles/{profile_id}/delete" style="display:inline;" onsubmit="return confirm(\\x27削除してよろしいですか？\\x27);"><button type="submit" class="btn btn-danger">削除</button></form>'}
    </div>
    </form>"""
    return _page(f"プロファイル編集: {row['name']}", body)


@app.post("/profiles/create")
async def create_profile_form(request: Request):
    form = dict(await request.form())
    name, checks = _parse_profile_form(form)

    if not name:
        raise HTTPException(status_code=400, detail="Name is required")

    db = get_db()
    try:
        db.execute(
            "INSERT INTO check_profiles (name, checks_json) VALUES (?, ?)",
            (name, json.dumps(checks, ensure_ascii=False)),
        )
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Profile name already exists")

    return RedirectResponse("/profiles", status_code=303)


@app.post("/profiles/{profile_id}/save")
async def save_profile_form(profile_id: int, request: Request):
    form = dict(await request.form())
    name, checks = _parse_profile_form(form)

    db = get_db()
    row = db.execute("SELECT name FROM check_profiles WHERE id = ?", (profile_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Profile not found")

    update_name = name if row["name"] != "default" else "default"
    db.execute(
        "UPDATE check_profiles SET name=?, checks_json=?, version=version+1, updated_at=datetime('now') WHERE id=?",
        (update_name, json.dumps(checks, ensure_ascii=False), profile_id),
    )
    db.commit()

    return RedirectResponse("/profiles", status_code=303)


@app.post("/profiles/{profile_id}/delete")
async def delete_profile_form(profile_id: int):
    db = get_db()
    row = db.execute("SELECT name FROM check_profiles WHERE id = ?", (profile_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Profile not found")
    if row["name"] == "default":
        raise HTTPException(status_code=400, detail="Cannot delete default profile")

    # Reassign targets to default (NULL = default)
    db.execute("UPDATE targets SET profile_id = NULL WHERE profile_id = ?", (profile_id,))
    db.execute("DELETE FROM check_profiles WHERE id = ?", (profile_id,))
    db.commit()

    return RedirectResponse("/profiles", status_code=303)


# --- Alert Management ---

@app.get("/alerts", response_class=HTMLResponse)
async def alerts_page():
    db = get_db()
    settings = db.execute("SELECT * FROM alert_settings WHERE id = 1").fetchone()
    smtp_status = "有効" if settings and settings["smtp_enabled"] else "無効"
    smtp_color = "#22c55e" if settings and settings["smtp_enabled"] else "#9ca3af"

    alerts = db.execute(
        "SELECT * FROM alert_history ORDER BY sent_at DESC LIMIT 100"
    ).fetchall()

    rows = ""
    for a in alerts:
        rows += f"""
        <tr>
            <td>{a['sent_at'][:19]}</td>
            <td>{a['target_name']}</td>
            <td><span class="badge" style="background:{_status_color(a['status'])};">{a['status']}</span></td>
            <td>{a['message'] or ''}</td>
            <td><a href="/report/{a['report_id']}">レポート</a></td>
        </tr>"""

    body = f"""
    <h1>アラート</h1>
    <p style="color:#6b7280; margin-bottom:16px;">
        メール通知: <span class="badge" style="background:{smtp_color};">{smtp_status}</span>
        <a href="/alerts/settings" class="btn" style="margin-left:12px;">通知設定</a>
    </p>

    <h2>アラート履歴</h2>
    <table>
    <thead><tr><th>日時</th><th>ターゲット</th><th>ステータス</th><th>メッセージ</th><th></th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="5" style="color:#9ca3af;">アラート履歴はまだありません</td></tr>'}</tbody>
    </table>"""

    return _page("アラート", body)


@app.get("/alerts/settings", response_class=HTMLResponse)
async def alert_settings_page():
    db = get_db()
    s = db.execute("SELECT * FROM alert_settings WHERE id = 1").fetchone()
    s = dict(s) if s else {}

    def chk(field):
        return "checked" if s.get(field, 0) else ""

    body = f"""
    <h1>アラート通知設定</h1>
    <form method="POST" action="/alerts/settings/save" style="max-width:600px;">

    <fieldset>
        <legend>SMTP設定</legend>
        <div class="field">
            <label><input type="checkbox" name="smtp_enabled" {chk('smtp_enabled')}> メール通知を有効にする</label>
        </div>
        <div class="field">
            <label>SMTPホスト</label>
            <input type="text" name="smtp_host" value="{s.get('smtp_host', '')}" style="width:100%;" placeholder="smtp.example.com">
        </div>
        <div class="field">
            <label>SMTPポート</label>
            <input type="number" name="smtp_port" value="{s.get('smtp_port', 587)}" style="width:120px;">
        </div>
        <div class="field">
            <label><input type="checkbox" name="smtp_use_tls" {chk('smtp_use_tls')}> STARTTLS を使用</label>
        </div>
        <div class="field">
            <label>SMTPユーザー名</label>
            <input type="text" name="smtp_username" value="{s.get('smtp_username', '')}" style="width:100%;">
        </div>
        <div class="field">
            <label>SMTPパスワード</label>
            <input type="password" name="smtp_password" value="{s.get('smtp_password', '')}" style="width:100%;">
        </div>
        <div class="field">
            <label>差出人アドレス</label>
            <input type="email" name="smtp_from_address" value="{s.get('smtp_from_address', '')}" style="width:100%;" placeholder="healthcheck@example.com">
        </div>
        <div class="field">
            <label>宛先アドレス (カンマ区切りで複数指定可)</label>
            <input type="text" name="smtp_to_addresses" value="{s.get('smtp_to_addresses', '')}" style="width:100%;" placeholder="admin@example.com, ops@example.com">
        </div>
    </fieldset>

    <fieldset>
        <legend>通知条件</legend>
        <div class="field">
            <label><input type="checkbox" name="notify_on_warning" {chk('notify_on_warning')}> WARNING時に通知</label>
        </div>
        <div class="field">
            <label><input type="checkbox" name="notify_on_critical" {chk('notify_on_critical')}> CRITICAL時に通知</label>
        </div>
        <div class="field">
            <label><input type="checkbox" name="notify_on_recovery" {chk('notify_on_recovery')}> 復旧時に通知</label>
        </div>
        <p style="font-size:0.85em; color:#6b7280; margin-top:8px;">
            ※ 同じステータスが継続する場合は通知しません（状態変化時のみ通知）
        </p>
    </fieldset>

    <div class="actions">
        <button type="submit" class="btn btn-primary">保存</button>
        <a href="/alerts" class="btn">キャンセル</a>
        <button type="submit" formaction="/alerts/settings/test" class="btn btn-success">テストメール送信</button>
    </div>
    </form>"""

    return _page("アラート通知設定", body)


@app.post("/alerts/settings/save")
async def save_alert_settings(request: Request):
    form = dict(await request.form())
    db = get_db()
    db.execute("""
        UPDATE alert_settings SET
            smtp_enabled=?, smtp_host=?, smtp_port=?, smtp_use_tls=?,
            smtp_username=?, smtp_password=?, smtp_from_address=?, smtp_to_addresses=?,
            notify_on_warning=?, notify_on_critical=?, notify_on_recovery=?,
            updated_at=datetime('now')
        WHERE id = 1
    """, (
        1 if "smtp_enabled" in form else 0,
        form.get("smtp_host", "").strip(),
        int(form.get("smtp_port", 587)),
        1 if "smtp_use_tls" in form else 0,
        form.get("smtp_username", "").strip(),
        form.get("smtp_password", ""),
        form.get("smtp_from_address", "").strip(),
        form.get("smtp_to_addresses", "").strip(),
        1 if "notify_on_warning" in form else 0,
        1 if "notify_on_critical" in form else 0,
        1 if "notify_on_recovery" in form else 0,
    ))
    db.commit()
    return RedirectResponse("/alerts/settings", status_code=303)


@app.post("/alerts/settings/test")
async def test_alert_email(request: Request):
    form = dict(await request.form())

    settings = {
        "smtp_host": form.get("smtp_host", "").strip(),
        "smtp_port": int(form.get("smtp_port", 587)),
        "smtp_use_tls": 1 if "smtp_use_tls" in form else 0,
        "smtp_username": form.get("smtp_username", "").strip(),
        "smtp_password": form.get("smtp_password", ""),
        "smtp_from_address": form.get("smtp_from_address", "").strip(),
        "smtp_to_addresses": form.get("smtp_to_addresses", "").strip(),
    }

    test_checks = [{"check": "db_connection", "status": "OK"}]
    success = _send_alert_email("テスト送信", "OK", test_checks, settings, is_recovery=False)

    if success:
        # Save the settings as well
        db = get_db()
        db.execute("""
            UPDATE alert_settings SET
                smtp_enabled=?, smtp_host=?, smtp_port=?, smtp_use_tls=?,
                smtp_username=?, smtp_password=?, smtp_from_address=?, smtp_to_addresses=?,
                notify_on_warning=?, notify_on_critical=?, notify_on_recovery=?,
                updated_at=datetime('now')
            WHERE id = 1
        """, (
            1 if "smtp_enabled" in form else 0,
            settings["smtp_host"],
            settings["smtp_port"],
            settings["smtp_use_tls"],
            settings["smtp_username"],
            settings["smtp_password"],
            settings["smtp_from_address"],
            settings["smtp_to_addresses"],
            1 if "notify_on_warning" in form else 0,
            1 if "notify_on_critical" in form else 0,
            1 if "notify_on_recovery" in form else 0,
        ))
        db.commit()

    return RedirectResponse("/alerts/settings", status_code=303)


# --- Central Server Settings ---

@app.get("/central/settings", response_class=HTMLResponse)
async def central_settings_page():
    db = get_db()
    s = db.execute("SELECT * FROM central_settings WHERE id = 1").fetchone()
    s = dict(s) if s else {}

    enabled_checked = "checked" if s.get("enabled", 0) else ""
    status_text = "有効" if s.get("enabled") else "無効"
    status_color = "#22c55e" if s.get("enabled") else "#9ca3af"

    body = f"""
    <h1>中央管理センター連携設定</h1>
    <p style="color:#6b7280; margin-bottom:16px;">
        チェック結果を中央管理センターに自動送信します。
        ステータス: <span class="badge" style="background:{status_color};">{status_text}</span>
    </p>

    <form method="POST" action="/central/settings/save" style="max-width:600px;">
    <fieldset>
        <legend>接続設定</legend>
        <div class="field">
            <label><input type="checkbox" name="enabled" {enabled_checked}> 中央サーバーへの送信を有効にする</label>
        </div>
        <div class="field">
            <label>拠点名 (中央サーバーで表示される名前)</label>
            <input type="text" name="site_name" value="{s.get('site_name', '')}" style="width:100%;"
                   placeholder="例: 東京拠点、A社サイト">
        </div>
        <div class="field">
            <label>中央サーバーURL</label>
            <input type="url" name="central_url" value="{s.get('central_url', '')}" style="width:100%;"
                   placeholder="https://central.example.com:9000">
            <p style="font-size:0.8em; color:#6b7280; margin-top:4px;">
                中央管理センターのベースURLを入力してください（末尾の/は不要）
            </p>
        </div>
        <div class="field">
            <label>APIキー</label>
            <input type="text" name="api_key" value="{s.get('api_key', '')}" style="width:100%; font-family:monospace;"
                   placeholder="中央サーバーで発行されたAPIキーを入力">
        </div>
    </fieldset>

    <div class="actions">
        <button type="submit" class="btn btn-primary">保存</button>
        <a href="/" class="btn">キャンセル</a>
        <button type="submit" formaction="/central/settings/test" class="btn btn-success">接続テスト</button>
    </div>
    </form>"""

    return _page("中央管理センター連携", body)


@app.post("/central/settings/save")
async def save_central_settings(request: Request):
    form = dict(await request.form())
    db = get_db()
    db.execute("""
        UPDATE central_settings SET
            enabled=?, central_url=?, api_key=?, site_name=?,
            updated_at=datetime('now')
        WHERE id = 1
    """, (
        1 if "enabled" in form else 0,
        form.get("central_url", "").strip().rstrip("/"),
        form.get("api_key", "").strip(),
        form.get("site_name", "").strip(),
    ))
    db.commit()
    return RedirectResponse("/central/settings", status_code=303)


@app.post("/central/settings/test")
async def test_central_connection(request: Request):
    form = dict(await request.form())

    central_url = form.get("central_url", "").strip().rstrip("/")
    api_key = form.get("api_key", "").strip()

    if not central_url or not api_key:
        raise HTTPException(status_code=400, detail="URLとAPIキーを入力してください")

    # Send a test report
    test_payload = json.dumps({
        "target_name": "接続テスト",
        "oracle_host": "test",
        "service_name": "test",
        "profile_name": "default",
        "overall_status": "OK",
        "report_json": json.dumps({
            "timestamp": datetime.utcnow().isoformat(),
            "overall_status": "OK",
            "checks": [{"check": "db_connection", "status": "OK", "details": {"message": "接続テスト"}}],
        }, ensure_ascii=False),
        "reported_at": datetime.utcnow().isoformat(),
    }, ensure_ascii=False).encode("utf-8")

    url = f"{central_url}/api/v1/reports"
    req = urllib.request.Request(
        url,
        data=test_payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            # Save settings on success
            db = get_db()
            db.execute("""
                UPDATE central_settings SET
                    enabled=?, central_url=?, api_key=?, site_name=?,
                    updated_at=datetime('now')
                WHERE id = 1
            """, (
                1 if "enabled" in form else 0,
                central_url,
                api_key,
                form.get("site_name", "").strip(),
            ))
            db.commit()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace") if e.fp else ""
        raise HTTPException(status_code=502, detail=f"中央サーバーからエラー応答: HTTP {e.code} - {body}")
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"中央サーバーへの接続に失敗: {e}")

    return RedirectResponse("/central/settings", status_code=303)

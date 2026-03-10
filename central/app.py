"""Oracle Health Check - Central Management Center

Receives health check reports from site servers via HTTPS API,
aggregates data, and provides a cross-site dashboard.

Run: uvicorn app:app --host 0.0.0.0 --port 9000
"""

import json
import secrets
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI(title="Oracle Health Check - Central")

DB_PATH = Path(__file__).parent / "data" / "central.db"

_local = threading.local()


# --- Check Metadata (display labels only, must match site server) ---

CHECK_LABELS = {
    "db_connection": "DB接続",
    "tablespace_usage": "テーブルスペース",
    "sessions": "セッション",
    "alert_log": "アラートログ",
    "lock_contention": "ロック競合",
    "long_running_sql": "長時間SQL",
    "rman_backup": "RMANバックアップ",
    "invalid_objects": "無効オブジェクト",
    "redo_log": "REDOログ",
    "scheduler_jobs": "スケジューラ",
}

CHECK_KEYS = list(CHECK_LABELS.keys())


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
        CREATE TABLE IF NOT EXISTS sites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            api_key TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now'))
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site_id INTEGER NOT NULL,
            site_name TEXT NOT NULL,
            target_name TEXT NOT NULL,
            oracle_host TEXT,
            service_name TEXT,
            profile_name TEXT,
            overall_status TEXT NOT NULL,
            report_json TEXT NOT NULL,
            reported_at TEXT NOT NULL,
            received_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (site_id) REFERENCES sites(id)
        )
    """)
    db.execute("CREATE INDEX IF NOT EXISTS idx_reports_site ON reports(site_id)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_reports_received ON reports(received_at DESC)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_reports_target ON reports(site_id, target_name)")

    db.commit()


@app.on_event("startup")
def startup():
    init_db()


# --- API: Receive Reports ---

@app.post("/api/v1/reports")
async def receive_report(request: Request, authorization: str = Header(None)):
    """Receive a health check report from a site server."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")

    api_key = authorization[7:]
    db = get_db()
    site = db.execute("SELECT id, name, enabled FROM sites WHERE api_key = ?", (api_key,)).fetchone()

    if not site:
        raise HTTPException(status_code=401, detail="Invalid API key")
    if not site["enabled"]:
        raise HTTPException(status_code=403, detail="Site is disabled")

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    required = ["target_name", "overall_status", "report_json", "reported_at"]
    for field in required:
        if field not in body:
            raise HTTPException(status_code=400, detail=f"Missing field: {field}")

    report_json = body["report_json"]
    if isinstance(report_json, dict):
        report_json = json.dumps(report_json, ensure_ascii=False)

    db.execute("""
        INSERT INTO reports (site_id, site_name, target_name, oracle_host, service_name,
                             profile_name, overall_status, report_json, reported_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        site["id"],
        site["name"],
        body["target_name"],
        body.get("oracle_host", ""),
        body.get("service_name", ""),
        body.get("profile_name", ""),
        body["overall_status"],
        report_json,
        body["reported_at"],
    ))
    db.commit()

    report_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    return {"status": "ok", "report_id": report_id}


# --- CSS & Layout ---

_CSS = """
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f0f4f8; color: #1f2937; }
.container { max-width: 1400px; margin: 0 auto; padding: 20px; }
h1 { margin-bottom: 8px; }
h2 { margin: 24px 0 12px; color: #374151; }
nav { margin-bottom: 20px; display: flex; gap: 16px; border-bottom: 2px solid #2563eb; padding-bottom: 12px; }
nav a { color: #2563eb; text-decoration: none; font-weight: 500; }
nav a:hover { text-decoration: underline; }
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
.btn-danger { background: #ef4444; color: white; border-color: #ef4444; }
.btn-danger:hover { background: #dc2626; }
input, select, textarea { padding: 6px 10px; border: 1px solid #d1d5db; border-radius: 6px; font-size: 0.9em; }
fieldset { border: 1px solid #e5e7eb; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
legend { font-weight: 600; padding: 0 8px; }
.field { margin-bottom: 12px; }
.field label { display: block; font-size: 0.85em; color: #6b7280; margin-bottom: 4px; }
.actions { display: flex; gap: 8px; flex-wrap: wrap; }
.matrix-wrap { overflow-x: auto; margin-bottom: 24px; }
.matrix-table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); font-size: 0.85em; }
.matrix-table th, .matrix-table td { padding: 8px 10px; text-align: center; border-bottom: 1px solid #e5e7eb; white-space: nowrap; }
.matrix-table th { background: #f3f4f6; font-weight: 600; font-size: 0.8em; }
.matrix-table td:first-child, .matrix-table th:first-child { text-align: left; }
.matrix-table .badge { font-size: 0.75em; padding: 2px 6px; }
.site-header { background: #1e3a5f; color: white; padding: 2px 10px; border-radius: 4px; font-size: 0.75em; margin-right: 8px; }
"""

_NAV = """<nav>
    <a href="/">ダッシュボード</a>
    <a href="/sites">拠点管理</a>
</nav>"""


def _status_color(s):
    return {"OK": "#22c55e", "WARNING": "#f59e0b", "CRITICAL": "#ef4444"}.get(s, "#9ca3af")


def _page(title, body):
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title} - Central</title><style>{_CSS}</style></head>
<body><div class="container">
<div style="display:flex; align-items:center; gap:12px; margin-bottom:8px;">
    <span style="background:#1e3a5f; color:white; padding:4px 12px; border-radius:6px; font-size:0.85em; font-weight:600;">CENTRAL</span>
    <span style="color:#6b7280; font-size:0.9em;">管理センター</span>
</div>
{_NAV}{body}</div></body></html>"""


# --- Dashboard ---

@app.get("/", response_class=HTMLResponse)
async def dashboard():
    db = get_db()

    sites = db.execute("SELECT id, name FROM sites WHERE enabled = 1 ORDER BY name").fetchall()

    # Get latest report per (site, target) pair
    latest = db.execute("""
        SELECT r.id, r.site_id, r.site_name, r.target_name, r.oracle_host,
               r.service_name, r.overall_status, r.report_json, r.reported_at
        FROM reports r
        INNER JOIN (
            SELECT site_id, target_name, MAX(id) AS max_id
            FROM reports
            GROUP BY site_id, target_name
        ) latest ON r.id = latest.max_id
        ORDER BY r.site_name, r.target_name
    """).fetchall()

    # Build matrix: site_name / target_name -> check statuses
    matrix_data = []  # list of (site_name, target_name, report_id, overall_status, {check: status})
    for r in latest:
        check_statuses = {}
        try:
            rpt = json.loads(r["report_json"])
            check_statuses = {c["check"]: c["status"] for c in rpt.get("checks", [])}
        except (json.JSONDecodeError, KeyError):
            pass
        matrix_data.append((
            r["site_name"], r["target_name"], r["id"],
            r["overall_status"], check_statuses,
        ))

    # Matrix table
    matrix_header = '<th>拠点</th><th>ターゲット</th><th>全体</th>'
    for ck in CHECK_KEYS:
        matrix_header += f'<th>{CHECK_LABELS[ck]}</th>'

    matrix_rows = ""
    for site_name, target_name, report_id, overall, cs in matrix_data:
        overall_color = _status_color(overall)
        matrix_rows += f'<tr><td><span class="site-header">{site_name}</span></td>'
        matrix_rows += f'<td><a href="/report/{report_id}">{target_name}</a></td>'
        matrix_rows += f'<td><span class="badge" style="background:{overall_color};">{overall}</span></td>'
        for ck in CHECK_KEYS:
            st = cs.get(ck)
            if st:
                short = {"OK": "OK", "WARNING": "WARN", "CRITICAL": "CRIT"}.get(st, st)
                matrix_rows += f'<td><span class="badge" style="background:{_status_color(st)};">{short}</span></td>'
            else:
                matrix_rows += '<td><span class="badge" style="background:#d1d5db;">-</span></td>'
        matrix_rows += '</tr>'

    # Summary counts
    total_targets = len(matrix_data)
    ok_count = sum(1 for _, _, _, s, _ in matrix_data if s == "OK")
    warn_count = sum(1 for _, _, _, s, _ in matrix_data if s == "WARNING")
    crit_count = sum(1 for _, _, _, s, _ in matrix_data if s == "CRITICAL")

    summary = f"""
    <div style="display:flex; gap:16px; margin-bottom:20px;">
        <div class="card" style="flex:1; text-align:center;">
            <div style="font-size:2em; font-weight:bold;">{len(sites)}</div>
            <div style="color:#6b7280;">登録拠点</div>
        </div>
        <div class="card" style="flex:1; text-align:center;">
            <div style="font-size:2em; font-weight:bold;">{total_targets}</div>
            <div style="color:#6b7280;">監視ターゲット</div>
        </div>
        <div class="card" style="flex:1; text-align:center;">
            <div style="font-size:2em; font-weight:bold; color:#22c55e;">{ok_count}</div>
            <div style="color:#6b7280;">OK</div>
        </div>
        <div class="card" style="flex:1; text-align:center;">
            <div style="font-size:2em; font-weight:bold; color:#f59e0b;">{warn_count}</div>
            <div style="color:#6b7280;">WARNING</div>
        </div>
        <div class="card" style="flex:1; text-align:center;">
            <div style="font-size:2em; font-weight:bold; color:#ef4444;">{crit_count}</div>
            <div style="color:#6b7280;">CRITICAL</div>
        </div>
    </div>"""

    # Recent reports
    recent = db.execute(
        "SELECT id, site_name, target_name, oracle_host, service_name, overall_status, reported_at "
        "FROM reports ORDER BY received_at DESC LIMIT 30"
    ).fetchall()

    recent_rows = ""
    for r in recent:
        recent_rows += f"""
        <tr>
            <td><a href="/report/{r['id']}">{r['id']}</a></td>
            <td><span class="site-header">{r['site_name']}</span></td>
            <td>{r['target_name']}</td>
            <td>{r['oracle_host']}/{r['service_name']}</td>
            <td><span class="badge" style="background:{_status_color(r['overall_status'])};">{r['overall_status']}</span></td>
            <td>{r['reported_at'][:19]}</td>
        </tr>"""

    body = f"""
    <h1>Oracle Health Check 管理センター</h1>
    {summary}

    <h2>ステータスマトリクス (拠点別 × チェック項目別)</h2>
    <div class="matrix-wrap">
    <table class="matrix-table">
    <thead><tr>{matrix_header}</tr></thead>
    <tbody>{matrix_rows if matrix_rows else '<tr><td colspan="13" style="color:#9ca3af;">レポートはまだ受信されていません</td></tr>'}</tbody>
    </table>
    </div>

    <h2>最近のレポート</h2>
    <table>
    <thead><tr><th>ID</th><th>拠点</th><th>ターゲット</th><th>データベース</th><th>ステータス</th><th>実行日時</th></tr></thead>
    <tbody>{recent_rows if recent_rows else '<tr><td colspan="6" style="color:#9ca3af;">レポートはまだありません</td></tr>'}</tbody>
    </table>"""

    return _page("ダッシュボード", body)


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
        label = CHECK_LABELS.get(check["check"], check["check"])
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
        拠点: <span class="site-header">{row['site_name']}</span>
        ターゲット: <strong>{row['target_name']}</strong> |
        DB: <strong>{row['oracle_host']}/{row['service_name']}</strong> |
        プロファイル: <strong>{row['profile_name'] or 'default'}</strong> |
        ステータス: <span class="badge" style="background:{_status_color(row['overall_status'])};">{row['overall_status']}</span> |
        実行: {row['reported_at'][:19]}
    </p>
    {checks_html}"""

    return _page(f"レポート #{report_id}", body)


# --- Site Management ---

@app.get("/sites", response_class=HTMLResponse)
async def sites_page():
    db = get_db()
    sites = db.execute("SELECT * FROM sites ORDER BY name").fetchall()

    rows = ""
    for s in sites:
        enabled_text = "有効" if s["enabled"] else "停止"
        enabled_color = "#22c55e" if s["enabled"] else "#9ca3af"

        # Count reports
        report_count = db.execute(
            "SELECT COUNT(*) as cnt FROM reports WHERE site_id = ?", (s["id"],)
        ).fetchone()["cnt"]
        last_report = db.execute(
            "SELECT reported_at FROM reports WHERE site_id = ? ORDER BY received_at DESC LIMIT 1", (s["id"],)
        ).fetchone()
        last_time = last_report["reported_at"][:19] if last_report else "-"

        rows += f"""
        <tr>
            <td>{s['name']}</td>
            <td><code style="background:#f3f4f6; padding:2px 6px; border-radius:4px; font-size:0.85em;">{s['api_key'][:8]}...</code></td>
            <td><span class="badge" style="background:{enabled_color};">{enabled_text}</span></td>
            <td>{report_count}</td>
            <td>{last_time}</td>
            <td>{s['created_at'][:19]}</td>
            <td class="actions">
                <a href="/sites/{s['id']}/edit" class="btn" style="font-size:0.8em; padding:3px 10px;">編集</a>
                <form method="POST" action="/sites/{s['id']}/delete" style="display:inline;"
                      onsubmit="return confirm('削除してよろしいですか？関連レポートも削除されます。');">
                    <button type="submit" class="btn btn-danger" style="font-size:0.8em; padding:3px 10px;">削除</button>
                </form>
            </td>
        </tr>"""

    body = f"""
    <h1>拠点管理</h1>
    <p style="color:#6b7280; margin-bottom:16px;">
        各拠点サーバーの登録とAPIキーの管理を行います。拠点サーバーはこのAPIキーを使用してレポートを送信します。
    </p>
    <div style="margin-bottom:24px;">
        <a href="/sites/new" class="btn btn-primary">新規拠点追加</a>
    </div>

    <table>
    <thead><tr><th>拠点名</th><th>APIキー</th><th>状態</th><th>レポート数</th><th>最終受信</th><th>登録日</th><th></th></tr></thead>
    <tbody>{rows if rows else '<tr><td colspan="7" style="color:#9ca3af;">拠点が登録されていません</td></tr>'}</tbody>
    </table>"""

    return _page("拠点管理", body)


@app.get("/sites/new", response_class=HTMLResponse)
async def new_site_page():
    new_key = secrets.token_urlsafe(32)
    body = f"""
    <h1>新規拠点追加</h1>
    <form method="POST" action="/sites/create" style="max-width:600px;">
    <div class="field">
        <label>拠点名</label>
        <input type="text" name="name" required style="width:100%;" placeholder="例: 東京拠点、A社サイト">
    </div>
    <div class="field">
        <label>APIキー (自動生成済み、変更可)</label>
        <input type="text" name="api_key" value="{new_key}" required style="width:100%; font-family:monospace;">
    </div>
    <div class="actions">
        <button type="submit" class="btn btn-primary">登録</button>
        <a href="/sites" class="btn">キャンセル</a>
    </div>
    </form>"""
    return _page("新規拠点追加", body)


@app.post("/sites/create")
async def create_site(request: Request):
    form = dict(await request.form())
    name = form.get("name", "").strip()
    api_key = form.get("api_key", "").strip()

    if not name or not api_key:
        raise HTTPException(status_code=400, detail="Name and API key are required")

    db = get_db()
    try:
        db.execute(
            "INSERT INTO sites (name, api_key) VALUES (?, ?)",
            (name, api_key),
        )
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Site name or API key already exists")

    return RedirectResponse("/sites", status_code=303)


@app.get("/sites/{site_id}/edit", response_class=HTMLResponse)
async def edit_site_page(site_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Site not found")

    enabled_checked = "checked" if row["enabled"] else ""

    body = f"""
    <h1>拠点編集: {row['name']}</h1>
    <form method="POST" action="/sites/{site_id}/save" style="max-width:600px;">
    <div class="field">
        <label>拠点名</label>
        <input type="text" name="name" value="{row['name']}" required style="width:100%;">
    </div>
    <div class="field">
        <label>APIキー</label>
        <input type="text" name="api_key" value="{row['api_key']}" required style="width:100%; font-family:monospace;">
        <p style="font-size:0.8em; color:#6b7280; margin-top:4px;">
            ※ APIキーを変更した場合は、拠点サーバー側の設定も更新してください。
        </p>
    </div>
    <div class="field">
        <label><input type="checkbox" name="enabled" {enabled_checked}> 有効</label>
    </div>
    <div class="actions">
        <button type="submit" class="btn btn-primary">保存</button>
        <a href="/sites" class="btn">キャンセル</a>
    </div>
    </form>"""

    return _page(f"拠点編集: {row['name']}", body)


@app.post("/sites/{site_id}/save")
async def save_site(site_id: int, request: Request):
    form = dict(await request.form())
    db = get_db()
    row = db.execute("SELECT * FROM sites WHERE id = ?", (site_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Site not found")

    db.execute("""
        UPDATE sites SET name=?, api_key=?, enabled=?, updated_at=datetime('now')
        WHERE id = ?
    """, (
        form.get("name", "").strip(),
        form.get("api_key", "").strip(),
        1 if "enabled" in form else 0,
        site_id,
    ))
    db.commit()
    return RedirectResponse("/sites", status_code=303)


@app.post("/sites/{site_id}/delete")
async def delete_site(site_id: int):
    db = get_db()
    db.execute("DELETE FROM reports WHERE site_id = ?", (site_id,))
    db.execute("DELETE FROM sites WHERE id = ?", (site_id,))
    db.commit()
    return RedirectResponse("/sites", status_code=303)

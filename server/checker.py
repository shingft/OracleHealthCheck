"""Oracle Database Health Check Functions

All checks are executed remotely via SQL*Net (oracledb thin mode).
No Oracle Client or agent installation required on the DB server.
"""

import oracledb
from datetime import datetime


def check_db_connection(conn: oracledb.Connection, config: dict) -> dict:
    """Check database connectivity, version, and instance status."""
    cursor = conn.cursor()

    cursor.execute("SELECT banner FROM v$version WHERE ROWNUM = 1")
    banner = cursor.fetchone()[0]

    cursor.execute("""
        SELECT instance_name, status, database_status,
               host_name, version, startup_time
        FROM v$instance
    """)
    row = cursor.fetchone()

    status = "OK" if row[1] in ("OPEN", "MOUNTED") else "CRITICAL"

    return {
        "check": "db_connection",
        "status": status,
        "details": {
            "banner": banner,
            "instance_name": row[0],
            "instance_status": row[1],
            "database_status": row[2],
            "host_name": row[3],
            "version": row[4],
            "startup_time": str(row[5]) if row[5] else None,
        },
    }


def check_tablespace_usage(conn: oracledb.Connection, config: dict) -> dict:
    """Check tablespace usage percentages."""
    warning_pct = config.get("warning_percent", 80)
    critical_pct = config.get("critical_percent", 90)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            t.tablespace_name,
            ROUND((t.used_space * ts.block_size) / 1024 / 1024, 2) AS used_mb,
            ROUND((t.tablespace_size * ts.block_size) / 1024 / 1024, 2) AS total_mb,
            ROUND(t.used_percent, 2) AS used_percent
        FROM dba_tablespace_usage_metrics t
        JOIN dba_tablespaces ts ON t.tablespace_name = ts.tablespace_name
        ORDER BY t.used_percent DESC
    """)
    rows = cursor.fetchall()

    tablespaces = []
    overall_status = "OK"
    for row in rows:
        ts_status = "OK"
        if row[3] >= critical_pct:
            ts_status = "CRITICAL"
            overall_status = "CRITICAL"
        elif row[3] >= warning_pct:
            ts_status = "WARNING"
            if overall_status == "OK":
                overall_status = "WARNING"

        tablespaces.append({
            "name": row[0],
            "used_mb": float(row[1]),
            "total_mb": float(row[2]),
            "used_percent": float(row[3]),
            "status": ts_status,
        })

    return {
        "check": "tablespace_usage",
        "status": overall_status,
        "details": {"tablespaces": tablespaces},
    }


def check_sessions(conn: oracledb.Connection, config: dict) -> dict:
    """Check active sessions and session limits."""
    warning_pct = config.get("warning_percent", 75)
    critical_pct = config.get("critical_percent", 90)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            (SELECT COUNT(*) FROM v$session WHERE type = 'USER') AS user_sessions,
            (SELECT COUNT(*) FROM v$session) AS total_sessions,
            (SELECT value FROM v$parameter WHERE name = 'sessions') AS max_sessions
        FROM dual
    """)
    row = cursor.fetchone()
    user_sessions = int(row[0])
    total_sessions = int(row[1])
    max_sessions = int(row[2])
    usage_pct = round(total_sessions / max_sessions * 100, 2) if max_sessions > 0 else 0

    status = "OK"
    if usage_pct >= critical_pct:
        status = "CRITICAL"
    elif usage_pct >= warning_pct:
        status = "WARNING"

    cursor.execute("""
        SELECT username, status, COUNT(*)
        FROM v$session
        WHERE type = 'USER'
        GROUP BY username, status
        ORDER BY COUNT(*) DESC
        FETCH FIRST 10 ROWS ONLY
    """)
    breakdown = [
        {"username": r[0], "status": r[1], "count": int(r[2])}
        for r in cursor.fetchall()
    ]

    return {
        "check": "sessions",
        "status": status,
        "details": {
            "user_sessions": user_sessions,
            "total_sessions": total_sessions,
            "max_sessions": max_sessions,
            "usage_percent": usage_pct,
            "breakdown": breakdown,
        },
    }


def check_alert_log(conn: oracledb.Connection, config: dict) -> dict:
    """Check alert log for ORA- errors via V$DIAG_ALERT_EXT (remote, no file access)."""
    hours = config.get("hours", 24)
    max_errors = config.get("max_errors", 50)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT originating_timestamp, message_text
        FROM v$diag_alert_ext
        WHERE originating_timestamp > SYSTIMESTAMP - NUMTODSINTERVAL(:hours, 'HOUR')
          AND message_text LIKE 'ORA-%%'
        ORDER BY originating_timestamp DESC
        FETCH FIRST :max_rows ROWS ONLY
    """, {"hours": hours, "max_rows": max_errors})

    errors = []
    for row in cursor.fetchall():
        errors.append({
            "timestamp": str(row[0]),
            "message": row[1].strip() if row[1] else "",
        })

    status = "OK" if not errors else "WARNING"

    return {
        "check": "alert_log",
        "status": status,
        "details": {
            "hours_checked": hours,
            "error_count": len(errors),
            "errors": errors,
        },
    }


def check_lock_contention(conn: oracledb.Connection, config: dict) -> dict:
    """Check for blocking lock sessions."""
    warning_seconds = config.get("warning_seconds", 60)
    critical_seconds = config.get("critical_seconds", 300)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            s1.sid AS blocking_sid,
            s1.username AS blocking_user,
            s1.machine AS blocking_machine,
            s2.sid AS waiting_sid,
            s2.username AS waiting_user,
            s2.seconds_in_wait
        FROM v$lock l1
        JOIN v$session s1 ON l1.sid = s1.sid
        JOIN v$lock l2 ON l1.id1 = l2.id1 AND l1.id2 = l2.id2 AND l1.type = l2.type
        JOIN v$session s2 ON l2.sid = s2.sid
        WHERE l1.block = 1 AND l2.request > 0
        ORDER BY s2.seconds_in_wait DESC
        FETCH FIRST 20 ROWS ONLY
    """)

    locks = []
    overall_status = "OK"
    for row in cursor.fetchall():
        wait_sec = int(row[5]) if row[5] else 0
        lock_status = "OK"
        if wait_sec >= critical_seconds:
            lock_status = "CRITICAL"
            overall_status = "CRITICAL"
        elif wait_sec >= warning_seconds:
            lock_status = "WARNING"
            if overall_status != "CRITICAL":
                overall_status = "WARNING"

        locks.append({
            "blocking_sid": int(row[0]),
            "blocking_user": row[1],
            "blocking_machine": row[2],
            "waiting_sid": int(row[3]),
            "waiting_user": row[4],
            "seconds_in_wait": wait_sec,
            "status": lock_status,
        })

    return {
        "check": "lock_contention",
        "status": overall_status,
        "details": {
            "blocking_count": len(locks),
            "locks": locks,
        },
    }


def check_long_running_sql(conn: oracledb.Connection, config: dict) -> dict:
    """Check for long-running SQL operations."""
    warning_seconds = config.get("warning_seconds", 3600)
    critical_seconds = config.get("critical_seconds", 7200)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            s.sid,
            s.username,
            s.sql_id,
            s.machine,
            ROUND((SYSDATE - s.sql_exec_start) * 86400) AS elapsed_seconds,
            (SELECT SUBSTR(sql_text, 1, 200)
             FROM v$sql q WHERE q.sql_id = s.sql_id AND ROWNUM = 1) AS sql_text
        FROM v$session s
        WHERE s.type = 'USER'
          AND s.status = 'ACTIVE'
          AND s.sql_exec_start IS NOT NULL
          AND (SYSDATE - s.sql_exec_start) * 86400 > :warning_sec
        ORDER BY s.sql_exec_start
        FETCH FIRST 20 ROWS ONLY
    """, {"warning_sec": warning_seconds})

    long_sqls = []
    overall_status = "OK"
    for row in cursor.fetchall():
        elapsed = int(row[4]) if row[4] else 0
        sql_status = "CRITICAL" if elapsed >= critical_seconds else "WARNING"
        if sql_status == "CRITICAL":
            overall_status = "CRITICAL"
        elif overall_status != "CRITICAL":
            overall_status = "WARNING"

        long_sqls.append({
            "sid": int(row[0]),
            "username": row[1],
            "sql_id": row[2],
            "machine": row[3],
            "elapsed_seconds": elapsed,
            "sql_text": row[5] or "",
            "status": sql_status,
        })

    if not long_sqls:
        overall_status = "OK"

    return {
        "check": "long_running_sql",
        "status": overall_status,
        "details": {
            "count": len(long_sqls),
            "queries": long_sqls,
        },
    }


def check_rman_backup(conn: oracledb.Connection, config: dict) -> dict:
    """Check RMAN backup status."""
    warning_hours = config.get("warning_hours", 48)
    critical_hours = config.get("critical_hours", 72)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT
            input_type,
            status,
            start_time,
            end_time,
            ROUND((end_time - start_time) * 86400) AS duration_seconds,
            output_bytes_display
        FROM v$rman_backup_job_details
        WHERE start_time > SYSDATE - 30
        ORDER BY start_time DESC
        FETCH FIRST 10 ROWS ONLY
    """)

    backups = []
    latest_success_age_hours = None
    now = datetime.now()
    for row in cursor.fetchall():
        backups.append({
            "type": row[0],
            "status": row[1],
            "start_time": str(row[2]),
            "end_time": str(row[3]),
            "duration_seconds": int(row[4]) if row[4] else 0,
            "output_size": row[5],
        })
        if row[1] == "COMPLETED" and latest_success_age_hours is None and row[2]:
            age = (now - row[2]).total_seconds() / 3600
            latest_success_age_hours = round(age, 1)

    status = "OK"
    if latest_success_age_hours is None:
        status = "CRITICAL"
    elif latest_success_age_hours >= critical_hours:
        status = "CRITICAL"
    elif latest_success_age_hours >= warning_hours:
        status = "WARNING"

    return {
        "check": "rman_backup",
        "status": status,
        "details": {
            "latest_success_hours_ago": latest_success_age_hours,
            "recent_backups": backups,
        },
    }


def check_invalid_objects(conn: oracledb.Connection, config: dict) -> dict:
    """Check for invalid database objects."""
    warning_count = config.get("warning_count", 5)
    critical_count = config.get("critical_count", 20)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT owner, object_type, object_name, last_ddl_time
        FROM dba_objects
        WHERE status = 'INVALID'
        ORDER BY last_ddl_time DESC NULLS LAST
        FETCH FIRST 50 ROWS ONLY
    """)

    objects = []
    for row in cursor.fetchall():
        objects.append({
            "owner": row[0],
            "type": row[1],
            "name": row[2],
            "last_ddl_time": str(row[3]) if row[3] else None,
        })

    total_count = len(objects)
    status = "OK"
    if total_count >= critical_count:
        status = "CRITICAL"
    elif total_count >= warning_count:
        status = "WARNING"

    return {
        "check": "invalid_objects",
        "status": status,
        "details": {
            "count": total_count,
            "objects": objects,
        },
    }


def check_redo_log(conn: oracledb.Connection, config: dict) -> dict:
    """Check redo log status and switch frequency."""
    max_switches = config.get("max_switches_per_hour", 20)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT group#, thread#, sequence#, bytes / 1024 / 1024 AS size_mb,
               members, status
        FROM v$log
        ORDER BY group#
    """)

    logs = []
    status = "OK"
    for row in cursor.fetchall():
        log_status = row[5]
        if log_status == "STALE" and status == "OK":
            status = "WARNING"

        logs.append({
            "group": int(row[0]),
            "thread": int(row[1]),
            "sequence": int(row[2]),
            "size_mb": float(row[3]),
            "members": int(row[4]),
            "status": log_status,
        })

    cursor.execute("""
        SELECT COUNT(*)
        FROM v$log_history
        WHERE first_time > SYSDATE - 1/24
    """)
    switches_last_hour = int(cursor.fetchone()[0])

    if switches_last_hour > max_switches and status == "OK":
        status = "WARNING"

    return {
        "check": "redo_log",
        "status": status,
        "details": {
            "logs": logs,
            "switches_last_hour": switches_last_hour,
        },
    }


def check_scheduler_jobs(conn: oracledb.Connection, config: dict) -> dict:
    """Check Oracle Scheduler job failures."""
    hours = config.get("hours", 24)

    cursor = conn.cursor()
    cursor.execute("""
        SELECT owner, job_name, status, actual_start_date,
               run_duration, error#, additional_info
        FROM dba_scheduler_job_run_details
        WHERE actual_start_date > SYSTIMESTAMP - NUMTODSINTERVAL(:hours, 'HOUR')
          AND status = 'FAILED'
        ORDER BY actual_start_date DESC
        FETCH FIRST 20 ROWS ONLY
    """, {"hours": hours})

    failures = []
    for row in cursor.fetchall():
        failures.append({
            "owner": row[0],
            "job_name": row[1],
            "status": row[2],
            "start_time": str(row[3]),
            "duration": str(row[4]) if row[4] else None,
            "error_number": int(row[5]) if row[5] else None,
            "info": (row[6] or "")[:200],
        })

    status = "OK" if not failures else "WARNING"

    return {
        "check": "scheduler_jobs",
        "status": status,
        "details": {
            "hours_checked": hours,
            "failure_count": len(failures),
            "failures": failures,
        },
    }


# --- Registry ---

CHECK_FUNCTIONS = {
    "db_connection": check_db_connection,
    "tablespace_usage": check_tablespace_usage,
    "sessions": check_sessions,
    "alert_log": check_alert_log,
    "lock_contention": check_lock_contention,
    "long_running_sql": check_long_running_sql,
    "rman_backup": check_rman_backup,
    "invalid_objects": check_invalid_objects,
    "redo_log": check_redo_log,
    "scheduler_jobs": check_scheduler_jobs,
}


def run_all_checks(host: str, port: int, service_name: str,
                   username: str, password: str,
                   checks_config: dict) -> dict:
    """Connect to Oracle DB and run all enabled checks.

    Returns a complete report dict.
    """
    timestamp = datetime.utcnow().isoformat()

    report = {
        "timestamp": timestamp,
        "oracle_host": host,
        "service_name": service_name,
        "checks": [],
        "overall_status": "OK",
    }

    try:
        dsn = oracledb.makedsn(host, port, service_name=service_name)
        conn = oracledb.connect(user=username, password=password, dsn=dsn)
    except Exception as e:
        report["checks"].append({
            "check": "db_connection",
            "status": "CRITICAL",
            "details": {"error": str(e)},
        })
        report["overall_status"] = "CRITICAL"
        return report

    try:
        for check_name, check_fn in CHECK_FUNCTIONS.items():
            cfg = checks_config.get(check_name, {})
            if not cfg.get("enabled", False):
                continue

            try:
                result = check_fn(conn, cfg)
            except Exception as e:
                result = {
                    "check": check_name,
                    "status": "UNKNOWN",
                    "details": {"error": str(e)},
                }

            report["checks"].append(result)
    finally:
        conn.close()

    # Determine overall status
    for check in report["checks"]:
        if check["status"] == "CRITICAL":
            report["overall_status"] = "CRITICAL"
            break
        elif check["status"] == "WARNING" and report["overall_status"] == "OK":
            report["overall_status"] = "WARNING"

    return report

"""Database repository and data access helpers for SentinelOS."""

from datetime import datetime, timezone
import json
from typing import Any

from backend.config import Config
from backend.database.db import db_session


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def get_user_by_username(username: str, db_path: str | None = None) -> dict[str, Any] | None:
    """Fetch a user record by username."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Fetch a user record by id without exposing password_hash."""
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, role, full_name, created_at, last_login FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def list_users(db_path: str | None = None) -> list[dict[str, Any]]:
    """List all users without password hashes."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT id, username, role, full_name, created_at, last_login FROM users ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def create_user(
    username: str,
    password_hash: str,
    role: str = "analyst",
    full_name: str = "",
    db_path: str | None = None,
) -> int:
    """Insert a new user and return the created id."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO users (username, password_hash, role, full_name, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username, password_hash, role, full_name, utc_now_iso()),
        )
        return int(cur.lastrowid)


def update_user_last_login(user_id: int, db_path: str | None = None) -> None:
    """Record user's last login timestamp."""
    with db_session(db_path) as conn:
        conn.execute(
            "UPDATE users SET last_login = ? WHERE id = ?",
            (utc_now_iso(), user_id),
        )


def delete_user(user_id: int, db_path: str | None = None) -> bool:
    """Delete a user by id."""
    with db_session(db_path) as conn:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def get_all_settings(db_path: str | None = None) -> dict[str, Any]:
    """Return merged application settings from DB with Config.DEFAULT_SETTINGS fallback."""
    merged = json.loads(json.dumps(Config.DEFAULT_SETTINGS))
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT key, value_json FROM settings").fetchall()
        for row in rows:
            try:
                merged[row["key"]] = json.loads(row["value_json"])
            except json.JSONDecodeError:
                pass
    return merged


def save_settings(updates: dict[str, Any], updated_by: str = "admin", db_path: str | None = None) -> dict[str, Any]:
    """Persist setting keys to SQLite and return the updated full configuration."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        for key, value in updates.items():
            if key not in Config.DEFAULT_SETTINGS:
                continue
            conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at, updated_by)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (key, json.dumps(value), now, updated_by),
            )
    return get_all_settings(db_path)


# ---------------------------------------------------------------------------
# System Metrics
# ---------------------------------------------------------------------------

def insert_system_metric(metric: dict[str, Any], db_path: str | None = None) -> int:
    """Insert a point-in-time system resource metric."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO system_metrics (
                timestamp, cpu_percent, ram_percent, ram_used_mb, ram_total_mb,
                disk_percent, net_sent_kbps, net_recv_kbps, active_processes, load_1m
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                metric.get("timestamp") or utc_now_iso(),
                float(metric.get("cpu_percent", 0.0)),
                float(metric.get("ram_percent", 0.0)),
                float(metric.get("ram_used_mb", 0.0)),
                float(metric.get("ram_total_mb", 0.0)),
                float(metric.get("disk_percent", 0.0)),
                float(metric.get("net_sent_kbps", 0.0)),
                float(metric.get("net_recv_kbps", 0.0)),
                int(metric.get("active_processes", 0)),
                float(metric.get("load_1m", 0.0)),
            ),
        )
        # Keep history bounded to latest 10,000 samples
        conn.execute(
            """
            DELETE FROM system_metrics
            WHERE id NOT IN (SELECT id FROM system_metrics ORDER BY id DESC LIMIT 10000)
            """
        )
        return int(cur.lastrowid)


def get_system_metrics_history(
    limit: int = 120,
    start_date: str | None = None,
    end_date: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Retrieve historical system metrics ordered oldest-to-newest."""
    clauses: list[str] = []
    params: list[Any] = []
    if start_date:
        clauses.append("timestamp >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("timestamp <= ?")
        params.append(end_date)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM system_metrics {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in reversed(rows)]


# ---------------------------------------------------------------------------
# Process Events
# ---------------------------------------------------------------------------

def insert_process_event(event: dict[str, Any], db_path: str | None = None) -> int:
    """Persist a suspicious process detection record."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO process_events (
                timestamp, pid, ppid, name, exe_path, username,
                cpu_percent, memory_percent, risk_score, risk_level,
                reasons_json, cmdline, connections_count, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.get("timestamp") or utc_now_iso(),
                int(event["pid"]),
                int(event.get("ppid", 0)),
                event["name"],
                event.get("exe_path", ""),
                event.get("username", ""),
                float(event.get("cpu_percent", 0.0)),
                float(event.get("memory_percent", 0.0)),
                int(event.get("risk_score", 0)),
                event.get("risk_level", "Low Risk"),
                json.dumps(event.get("reasons", [])),
                event.get("cmdline", ""),
                int(event.get("connections_count", 0)),
                event.get("status", ""),
            ),
        )
        return int(cur.lastrowid)


def list_process_events(
    limit: int = 100,
    risk_level: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Query historical process detection events."""
    clauses: list[str] = []
    params: list[Any] = []
    if risk_level and risk_level != "All":
        clauses.append("risk_level = ?")
        params.append(risk_level)
    if start_date:
        clauses.append("timestamp >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("timestamp <= ?")
        params.append(end_date)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM process_events {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            try:
                item["reasons"] = json.loads(item.pop("reasons_json", "[]"))
            except json.JSONDecodeError:
                item["reasons"] = []
            results.append(item)
        return results


# ---------------------------------------------------------------------------
# Resource Anomalies
# ---------------------------------------------------------------------------

def insert_resource_anomaly(anomaly: dict[str, Any], db_path: str | None = None) -> int:
    """Persist a resource anomaly record."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO resource_anomalies (
                timestamp, metric_type, current_value, baseline_mean,
                baseline_stddev, threshold, z_score, pid, process_name,
                description, severity
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                anomaly.get("timestamp") or utc_now_iso(),
                anomaly["metric_type"],
                float(anomaly["current_value"]),
                float(anomaly["baseline_mean"]),
                float(anomaly["baseline_stddev"]),
                float(anomaly["threshold"]),
                float(anomaly.get("z_score", 0.0)),
                anomaly.get("pid"),
                anomaly.get("process_name", ""),
                anomaly["description"],
                anomaly["severity"],
            ),
        )
        return int(cur.lastrowid)


def list_resource_anomalies(
    limit: int = 100,
    start_date: str | None = None,
    end_date: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Query stored resource anomaly records."""
    clauses: list[str] = []
    params: list[Any] = []
    if start_date:
        clauses.append("timestamp >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("timestamp <= ?")
        params.append(end_date)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM resource_anomalies {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# File Integrity Monitoring (FIM)
# ---------------------------------------------------------------------------

def list_fim_directories(db_path: str | None = None) -> list[dict[str, Any]]:
    """List configured FIM directories."""
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM fim_directories ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]


def add_fim_directory(
    path: str,
    recursive: bool = False,
    added_by: str = "admin",
    db_path: str | None = None,
) -> dict[str, Any]:
    """Add or update a monitored directory."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO fim_directories (path, recursive, enabled, added_by, created_at)
            VALUES (?, ?, 1, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                recursive = excluded.recursive,
                enabled = 1
            """,
            (path, 1 if recursive else 0, added_by, now),
        )
        row = conn.execute("SELECT * FROM fim_directories WHERE path = ?", (path,)).fetchone()
        return dict(row)


def remove_fim_directory(dir_id: int, db_path: str | None = None) -> bool:
    """Delete a monitored directory and its baseline entries."""
    with db_session(db_path) as conn:
        cur = conn.execute("DELETE FROM fim_directories WHERE id = ?", (dir_id,))
        return cur.rowcount > 0


def update_fim_directory_scan_stats(dir_id: int, file_count: int, db_path: str | None = None) -> None:
    """Update last scan timestamp and baseline file count."""
    with db_session(db_path) as conn:
        conn.execute(
            "UPDATE fim_directories SET last_scan_at = ?, file_count = ? WHERE id = ?",
            (utc_now_iso(), file_count, dir_id),
        )


def get_fim_baseline_map(directory_id: int | None = None, db_path: str | None = None) -> dict[str, dict[str, Any]]:
    """Return baseline files keyed by file_path."""
    with db_session(db_path) as conn:
        if directory_id is not None:
            rows = conn.execute(
                "SELECT * FROM fim_baseline WHERE directory_id = ?", (directory_id,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM fim_baseline").fetchall()
        return {r["file_path"]: dict(r) for r in rows}


def upsert_fim_baseline_entry(
    directory_id: int,
    file_path: str,
    sha256: str,
    size_bytes: int,
    mode: str,
    mtime: float,
    db_path: str | None = None,
) -> None:
    """Insert or update a file's SHA-256 baseline entry."""
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO fim_baseline (directory_id, file_path, sha256, size_bytes, mode, mtime, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_path) DO UPDATE SET
                directory_id = excluded.directory_id,
                sha256 = excluded.sha256,
                size_bytes = excluded.size_bytes,
                mode = excluded.mode,
                mtime = excluded.mtime,
                updated_at = excluded.updated_at
            """,
            (directory_id, file_path, sha256, size_bytes, mode, mtime, utc_now_iso()),
        )


def delete_fim_baseline_entry(file_path: str, db_path: str | None = None) -> None:
    """Remove a deleted file from baseline."""
    with db_session(db_path) as conn:
        conn.execute("DELETE FROM fim_baseline WHERE file_path = ?", (file_path,))


def insert_fim_event(event: dict[str, Any], db_path: str | None = None) -> int:
    """Persist a file integrity violation event."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO fim_events (
                timestamp, event_type, file_path, old_hash, new_hash,
                old_mode, new_mode, severity, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.get("timestamp") or utc_now_iso(),
                event["event_type"],
                event["file_path"],
                event.get("old_hash", ""),
                event.get("new_hash", ""),
                event.get("old_mode", ""),
                event.get("new_mode", ""),
                event.get("severity", "Medium"),
                event.get("details", ""),
            ),
        )
        return int(cur.lastrowid)


def list_fim_events(
    limit: int = 100,
    event_type: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Query file integrity events."""
    clauses: list[str] = []
    params: list[Any] = []
    if event_type and event_type != "All":
        clauses.append("event_type = ?")
        params.append(event_type)
    if start_date:
        clauses.append("timestamp >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("timestamp <= ?")
        params.append(end_date)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM fim_events {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def list_fim_baseline_files(limit: int = 200, db_path: str | None = None) -> list[dict[str, Any]]:
    """Return baseline file entries."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM fim_baseline ORDER BY updated_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Network Monitoring
# ---------------------------------------------------------------------------

def insert_network_snapshot(snapshot: dict[str, Any], db_path: str | None = None) -> int:
    """Persist a network traffic snapshot."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO network_snapshots (
                timestamp, bytes_sent, bytes_recv, packets_sent, packets_recv,
                send_rate_kbps, recv_rate_kbps, active_connections,
                listening_ports, suspicious_connections
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                snapshot.get("timestamp") or utc_now_iso(),
                int(snapshot.get("bytes_sent", 0)),
                int(snapshot.get("bytes_recv", 0)),
                int(snapshot.get("packets_sent", 0)),
                int(snapshot.get("packets_recv", 0)),
                float(snapshot.get("send_rate_kbps", 0.0)),
                float(snapshot.get("recv_rate_kbps", 0.0)),
                int(snapshot.get("active_connections", 0)),
                int(snapshot.get("listening_ports", 0)),
                int(snapshot.get("suspicious_connections", 0)),
            ),
        )
        conn.execute(
            """
            DELETE FROM network_snapshots
            WHERE id NOT IN (SELECT id FROM network_snapshots ORDER BY id DESC LIMIT 5000)
            """
        )
        return int(cur.lastrowid)


def insert_network_connection_records(records: list[dict[str, Any]], db_path: str | None = None) -> None:
    """Persist notable or suspicious network connection records."""
    if not records:
        return
    with db_session(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO network_connections (
                timestamp, protocol, local_addr, local_port,
                remote_addr, remote_port, status, pid, process_name,
                is_suspicious, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    r.get("timestamp") or utc_now_iso(),
                    r.get("protocol", "TCP"),
                    r.get("local_addr", ""),
                    int(r.get("local_port", 0)),
                    r.get("remote_addr", ""),
                    int(r.get("remote_port", 0)),
                    r.get("status", ""),
                    r.get("pid"),
                    r.get("process_name", ""),
                    1 if r.get("is_suspicious") else 0,
                    r.get("reason", ""),
                )
                for r in records
            ],
        )
        conn.execute(
            """
            DELETE FROM network_connections
            WHERE id NOT IN (SELECT id FROM network_connections ORDER BY id DESC LIMIT 5000)
            """
        )


def list_network_snapshots(
    limit: int = 120,
    start_date: str | None = None,
    end_date: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Retrieve network traffic history oldest-to-newest."""
    clauses: list[str] = []
    params: list[Any] = []
    if start_date:
        clauses.append("timestamp >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("timestamp <= ?")
        params.append(end_date)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM network_snapshots {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in reversed(rows)]


def list_network_connection_history(limit: int = 100, db_path: str | None = None) -> list[dict[str, Any]]:
    """Retrieve historical recorded network connections."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM network_connections ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

def insert_alert(alert: dict[str, Any], db_path: str | None = None) -> dict[str, Any]:
    """Insert a security alert and return the stored row."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts (
                alert_uid, title, description, severity, source,
                timestamp, related_entity, recommended_steps, status, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert["alert_uid"],
                alert["title"],
                alert["description"],
                alert["severity"],
                alert["source"],
                alert.get("timestamp") or utc_now_iso(),
                alert.get("related_entity", ""),
                alert.get("recommended_steps", ""),
                alert.get("status", "Open"),
                json.dumps(alert.get("metadata", {})),
            ),
        )
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (cur.lastrowid,)).fetchone()
        return _decode_alert(row)


def _decode_alert(row: Any) -> dict[str, Any]:
    item = dict(row)
    try:
        item["metadata"] = json.loads(item.pop("metadata_json", "{}"))
    except json.JSONDecodeError:
        item["metadata"] = {}
    return item


def list_alerts(
    limit: int = 200,
    severity: str | None = None,
    status: str | None = None,
    search: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Query alerts with optional severity, status, text search, and date range filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if severity and severity != "All":
        clauses.append("severity = ?")
        params.append(severity)
    if status and status != "All":
        clauses.append("status = ?")
        params.append(status)
    if search:
        like = f"%{search}%"
        clauses.append("(title LIKE ? OR description LIKE ? OR related_entity LIKE ? OR alert_uid LIKE ?)")
        params.extend([like, like, like, like])
    if start_date:
        clauses.append("timestamp >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("timestamp <= ?")
        params.append(end_date)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [_decode_alert(r) for r in rows]


def update_alert_status(
    alert_id: int,
    status: str,
    actor: str,
    db_path: str | None = None,
) -> dict[str, Any] | None:
    """Update an alert's triage status (Open, Acknowledged, Resolved)."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        if status == "Acknowledged":
            conn.execute(
                """
                UPDATE alerts
                SET status = ?, acknowledged_by = ?, acknowledged_at = ?
                WHERE id = ?
                """,
                (status, actor, now, alert_id),
            )
        elif status == "Resolved":
            conn.execute(
                """
                UPDATE alerts
                SET status = ?, resolved_by = ?, resolved_at = ?
                WHERE id = ?
                """,
                (status, actor, now, alert_id),
            )
        else:
            conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return _decode_alert(row) if row else None


def get_alert_counts_by_severity(db_path: str | None = None) -> dict[str, int]:
    """Return counts of alerts grouped by severity and status."""
    counts = {
        "total": 0,
        "open": 0,
        "acknowledged": 0,
        "resolved": 0,
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT severity, status, COUNT(*) as cnt FROM alerts GROUP BY severity, status").fetchall()
        for r in rows:
            cnt = int(r["cnt"])
            counts["total"] += cnt
            sev = r["severity"]
            st = r["status"]
            if sev in counts:
                counts[sev] += cnt
            if st == "Open":
                counts["open"] += cnt
            elif st == "Acknowledged":
                counts["acknowledged"] += cnt
            elif st == "Resolved":
                counts["resolved"] += cnt
    return counts


# ---------------------------------------------------------------------------
# Report History
# ---------------------------------------------------------------------------

def insert_report_record(record: dict[str, Any], db_path: str | None = None) -> int:
    """Record a generated security report in SQLite."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO report_history (
                report_uid, title, format, start_date, end_date,
                generated_by, created_at, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["report_uid"],
                record["title"],
                record["format"],
                record["start_date"],
                record["end_date"],
                record["generated_by"],
                record.get("created_at") or utc_now_iso(),
                json.dumps(record.get("summary", {})),
            ),
        )
        return int(cur.lastrowid)


def list_report_history(limit: int = 50, db_path: str | None = None) -> list[dict[str, Any]]:
    """List recently generated reports."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM report_history ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            try:
                item["summary"] = json.loads(item.pop("summary_json", "{}"))
            except json.JSONDecodeError:
                item["summary"] = {}
            out.append(item)
        return out

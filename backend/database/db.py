"""SQLite database management and schema initialization for SentinelOS."""

from contextlib import contextmanager
import json
import os
import sqlite3
import threading
from typing import Iterator

from backend.config import Config

_DB_LOCK = threading.RLock()


def resolve_db_path(db_path: str | None = None) -> str:
    """Resolve and ensure parent directory exists for the SQLite database file."""
    target = db_path or Config.DB_PATH
    parent = os.path.dirname(os.path.abspath(target))
    if parent:
        os.makedirs(parent, exist_ok=True)
    return target


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Create a configured SQLite connection with row factory and WAL mode."""
    path = resolve_db_path(db_path)
    conn = sqlite3.connect(path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def db_session(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Thread-safe transactional context manager for SQLite operations."""
    with _DB_LOCK:
        conn = get_connection(db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    full_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_login TEXT
);

CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    ram_percent REAL NOT NULL,
    ram_used_mb REAL NOT NULL,
    ram_total_mb REAL NOT NULL,
    disk_percent REAL NOT NULL,
    net_sent_kbps REAL NOT NULL DEFAULT 0,
    net_recv_kbps REAL NOT NULL DEFAULT 0,
    active_processes INTEGER NOT NULL DEFAULT 0,
    load_1m REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_system_metrics_ts ON system_metrics(timestamp);

CREATE TABLE IF NOT EXISTS process_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL,
    exe_path TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    cpu_percent REAL NOT NULL DEFAULT 0,
    memory_percent REAL NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'Low Risk',
    reasons_json TEXT NOT NULL DEFAULT '[]',
    cmdline TEXT NOT NULL DEFAULT '',
    connections_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_process_events_ts ON process_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_process_events_risk ON process_events(risk_level);

CREATE TABLE IF NOT EXISTS resource_anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    metric_type TEXT NOT NULL,
    current_value REAL NOT NULL,
    baseline_mean REAL NOT NULL,
    baseline_stddev REAL NOT NULL,
    threshold REAL NOT NULL,
    z_score REAL NOT NULL DEFAULT 0,
    pid INTEGER,
    process_name TEXT DEFAULT '',
    description TEXT NOT NULL,
    severity TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_resource_anomalies_ts ON resource_anomalies(timestamp);

CREATE TABLE IF NOT EXISTS fim_directories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    recursive INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    added_by TEXT NOT NULL DEFAULT 'system',
    created_at TEXT NOT NULL,
    last_scan_at TEXT,
    file_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS fim_baseline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    directory_id INTEGER NOT NULL,
    file_path TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    mode TEXT NOT NULL DEFAULT '',
    mtime REAL NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(directory_id) REFERENCES fim_directories(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_fim_baseline_dir ON fim_baseline(directory_id);

CREATE TABLE IF NOT EXISTS fim_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    file_path TEXT NOT NULL,
    old_hash TEXT DEFAULT '',
    new_hash TEXT DEFAULT '',
    old_mode TEXT DEFAULT '',
    new_mode TEXT DEFAULT '',
    severity TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_fim_events_ts ON fim_events(timestamp);

CREATE TABLE IF NOT EXISTS network_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    bytes_sent INTEGER NOT NULL DEFAULT 0,
    bytes_recv INTEGER NOT NULL DEFAULT 0,
    packets_sent INTEGER NOT NULL DEFAULT 0,
    packets_recv INTEGER NOT NULL DEFAULT 0,
    send_rate_kbps REAL NOT NULL DEFAULT 0,
    recv_rate_kbps REAL NOT NULL DEFAULT 0,
    active_connections INTEGER NOT NULL DEFAULT 0,
    listening_ports INTEGER NOT NULL DEFAULT 0,
    suspicious_connections INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_network_snapshots_ts ON network_snapshots(timestamp);

CREATE TABLE IF NOT EXISTS network_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    protocol TEXT NOT NULL,
    local_addr TEXT NOT NULL,
    local_port INTEGER NOT NULL,
    remote_addr TEXT NOT NULL DEFAULT '',
    remote_port INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT '',
    pid INTEGER,
    process_name TEXT NOT NULL DEFAULT '',
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_network_connections_ts ON network_connections(timestamp);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    related_entity TEXT NOT NULL DEFAULT '',
    recommended_steps TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open',
    acknowledged_by TEXT,
    acknowledged_at TEXT,
    resolved_by TEXT,
    resolved_at TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS report_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_uid TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    format TEXT NOT NULL,
    start_date TEXT NOT NULL,
    end_date TEXT NOT NULL,
    generated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}'
);
"""


def init_schema(db_path: str | None = None) -> None:
    """Create all SQLite tables and indexes if they do not already exist."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)

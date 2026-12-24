"""Application and security default configuration for SentinelOS."""

import os
import platform
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def default_fim_directories() -> list[dict]:
    """Return sensible, non-destructive default FIM directories based on OS."""
    if platform.system() == "Linux":
        candidates = [
            ("/etc", False),
            ("/usr/bin", False),
            ("/usr/sbin", False),
            ("/var/www", True),
        ]
        dirs = [
            {"path": path, "recursive": rec}
            for path, rec in candidates
            if os.path.exists(path)
        ]
        if dirs:
            return dirs
    # Fallback safe monitored workspace directory (works on Windows & unprivileged test runs)
    safe_dir = str((BASE_DIR / "data" / "monitored_sandbox").resolve())
    os.makedirs(safe_dir, exist_ok=True)
    return [{"path": safe_dir, "recursive": True}]


class Config:
    """Central configuration class for SentinelOS."""

    APP_NAME = "SentinelOS"
    VERSION = "1.0.0"

    SECRET_KEY = os.environ.get("SENTINEL_SECRET_KEY") or secrets.token_hex(32)
    HOST = os.environ.get("SENTINEL_HOST", "0.0.0.0")
    PORT = int(os.environ.get("SENTINEL_PORT", "5000"))

    DATA_DIR = BASE_DIR / "data"
    DB_PATH = os.environ.get("SENTINEL_DB_PATH", str(DATA_DIR / "sentinelos.db"))
    CORS_ORIGINS = [
        o.strip()
        for o in os.environ.get(
            "SENTINEL_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if o.strip()
    ]

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SENTINEL_COOKIE_SECURE", "false").lower() == "true"

    BOOTSTRAP_ADMIN_USER = os.environ.get("SENTINEL_ADMIN_USER", "admin")
    BOOTSTRAP_ADMIN_PASSWORD = os.environ.get("SENTINEL_ADMIN_PASSWORD", "SentinelAdmin!2026")
    BOOTSTRAP_ANALYST_USER = os.environ.get("SENTINEL_ANALYST_USER", "analyst")
    BOOTSTRAP_ANALYST_PASSWORD = os.environ.get("SENTINEL_ANALYST_PASSWORD", "SentinelAnalyst!2026")

    DEFAULT_SETTINGS = {
        "monitoring_interval_sec": int(os.environ.get("SENTINEL_MONITOR_INTERVAL", "3")),
        "cpu_alert_threshold": float(os.environ.get("SENTINEL_CPU_THRESHOLD", "85.0")),
        "ram_alert_threshold": float(os.environ.get("SENTINEL_RAM_THRESHOLD", "85.0")),
        "process_cpu_threshold": 60.0,
        "process_ram_threshold": 40.0,
        "anomaly_z_threshold": 2.5,
        "fim_max_files_per_dir": int(os.environ.get("SENTINEL_FIM_MAX_FILES", "5000")),
        "fim_enabled": True,
        "network_monitor_enabled": True,
        "alert_min_severity": "Informational",
        "auto_report_enabled": False,
        "auto_report_interval_hours": 24,
        "notifications_websocket": True,
        "notifications_sound": False,
        "process_rules": {
            "temp_dir_execution": True,
            "writable_dir_execution": True,
            "high_cpu_memory": True,
            "suspicious_parent_child": True,
            "suspicious_network": True,
            "missing_executable": True,
            "privilege_mismatch": True,
        },
        "risk_thresholds": {
            "medium": 30,
            "high": 55,
            "critical": 80,
        },
        "allowlisted_processes": [
            "systemd",
            "kthreadd",
            "python",
            "python3",
            "node",
            "code",
            "svchost.exe",
        ],
        "suspicious_temp_dirs": [
            "/tmp",
            "/var/tmp",
            "/dev/shm",
            "/run/shm",
            "appdata\\local\\temp",
            "\\temp\\",
        ],
    }

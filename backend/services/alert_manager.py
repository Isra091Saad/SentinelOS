"""Real-time security alert management, deduplication, and WebSocket delivery."""

from datetime import datetime, timezone
import secrets
import threading
import time
from typing import Any

from backend.database.models import get_all_settings, insert_alert

SEVERITY_RANK = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}


class AlertManager:
    """Central coordinator for creating, deduplicating, persisting, and broadcasting alerts."""

    def __init__(self, socketio: Any = None, db_path: str | None = None) -> None:
        self.socketio = socketio
        self.db_path = db_path
        self._lock = threading.Lock()
        self._recent_keys: dict[str, float] = {}
        self._counter = 0

    def set_socketio(self, socketio: Any) -> None:
        """Attach Flask-SocketIO instance after app creation."""
        self.socketio = socketio

    def _next_uid(self) -> str:
        with self._lock:
            self._counter += 1
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            return f"ALT-{stamp}-{self._counter:04d}-{secrets.token_hex(2).upper()}"

    def emit_alert(
        self,
        title: str,
        description: str,
        severity: str,
        source: str,
        related_entity: str = "",
        recommended_steps: str = "",
        dedupe_key: str | None = None,
        cooldown_seconds: int = 60,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Create, persist, and broadcast a security alert unless suppressed by cooldown or min severity."""
        settings = get_all_settings(self.db_path)
        min_sev = settings.get("alert_min_severity", "Informational")
        if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(min_sev, 0):
            return None

        now_mono = time.monotonic()
        if dedupe_key:
            with self._lock:
                last_seen = self._recent_keys.get(dedupe_key)
                if last_seen is not None and (now_mono - last_seen) < cooldown_seconds:
                    return None
                self._recent_keys[dedupe_key] = now_mono
                # Prune stale keys periodically
                if len(self._recent_keys) > 500:
                    cutoff = now_mono - 300
                    self._recent_keys = {k: v for k, v in self._recent_keys.items() if v > cutoff}

        alert_payload = {
            "alert_uid": self._next_uid(),
            "title": title,
            "description": description,
            "severity": severity if severity in SEVERITY_RANK else "Medium",
            "source": source,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "related_entity": related_entity,
            "recommended_steps": recommended_steps,
            "status": "Open",
            "metadata": metadata or {},
        }
        stored = insert_alert(alert_payload, db_path=self.db_path)

        if self.socketio and settings.get("notifications_websocket", True):
            try:
                self.socketio.emit("security_alert", stored)
            except Exception:
                pass
        return stored

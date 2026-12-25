"""Background monitoring orchestrator connecting all SentinelOS telemetry engines."""

import threading
import time
from typing import Any

from backend.database.models import (
    get_all_settings,
    get_system_metrics_history,
    insert_network_connection_records,
    insert_network_snapshot,
    insert_process_event,
    insert_system_metric,
)
from backend.services.anomaly_detector import ResourceAnomalyDetector
from backend.services.file_integrity import FileIntegrityMonitor
from backend.services.network_monitor import NetworkMonitor
from backend.services.process_detector import ProcessMonitorEngine
from backend.services.system_monitor import SystemMonitor


class MonitorOrchestrator:
    """Coordinates periodic monitoring cycles, persistence, alerting, and WebSocket push."""

    def __init__(self, alert_manager: Any, socketio: Any = None, db_path: str | None = None) -> None:
        self.alert_manager = alert_manager
        self.socketio = socketio
        self.db_path = db_path

        self.system_monitor = SystemMonitor()
        self.process_engine = ProcessMonitorEngine()
        self.anomaly_detector = ResourceAnomalyDetector()
        self.network_monitor = NetworkMonitor()
        self.fim_monitor = FileIntegrityMonitor(alert_manager=alert_manager, db_path=db_path)

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._latest_system: dict[str, Any] = {}
        self._latest_processes: list[dict[str, Any]] = []
        self._latest_network: dict[str, Any] = {}
        self._latest_anomalies: list[dict[str, Any]] = []

    def set_socketio(self, socketio: Any) -> None:
        self.socketio = socketio
        self.alert_manager.set_socketio(socketio)

    def start(self) -> None:
        """Warm baselines and launch monitoring + FIM threads without blocking HTTP startup."""
        if self._thread and self._thread.is_alive():
            return
        history = get_system_metrics_history(limit=120, db_path=self.db_path)
        self.anomaly_detector.seed_from_history(history)

        # Run one fast telemetry cycle immediately so initial API requests have live data
        try:
            self.run_cycle()
        except Exception:
            pass

        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="sentinel-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop monitoring thread and Watchdog cleanly."""
        self._stop_event.set()
        self.fim_monitor.stop()
        if self._thread:
            self._thread.join(timeout=4)

    def _loop(self) -> None:
        # Initialize FIM baseline and Watchdog asynchronously so port binding is instant
        try:
            self.fim_monitor.initialize_all_baselines(verify_only=False)
            self.fim_monitor.start()
        except Exception:
            pass

        while not self._stop_event.is_set():
            settings = get_all_settings(self.db_path)
            interval = max(2, min(60, int(settings.get("monitoring_interval_sec", 3))))
            if self._stop_event.wait(timeout=interval):
                break
            try:
                self.run_cycle()
            except Exception:
                # Keep monitoring resilient against transient OS errors
                pass

    def run_cycle(self) -> dict[str, Any]:
        """Execute a single monitoring cycle across system, process, anomaly, and network engines."""
        settings = get_all_settings(self.db_path)

        # 1. System metrics
        sys_snap = self.system_monitor.collect_snapshot()
        insert_system_metric(sys_snap, db_path=self.db_path)

        # 2. Process monitoring & threat scoring
        processes = self.process_engine.collect_processes(settings)
        flagged_procs = [p for p in processes if p["risk_score"] >= 30]
        for p in flagged_procs[:25]:
            insert_process_event(p, db_path=self.db_path)
            if p["risk_level"] in ("High Risk", "Critical Risk"):
                severity = "Critical" if p["risk_level"] == "Critical Risk" else "High"
                top_reason = p["reasons"][0]["explanation"] if p["reasons"] else "Multiple threat rules matched."
                self.alert_manager.emit_alert(
                    title=f"Suspicious Process Detected: {p['name']} (PID {p['pid']})",
                    description=(
                        f"Process '{p['name']}' (user: {p['username']}, exe: {p['exe_path'] or 'N/A'}) "
                        f"scored {p['risk_score']}/100 ({p['risk_level']}). {top_reason}"
                    ),
                    severity=severity,
                    source="Process Engine",
                    related_entity=f"PID {p['pid']} — {p['name']}",
                    recommended_steps=(
                        "1. Inspect the executable path, command line, and parent process.\n"
                        "2. Verify SHA-256 hash and check if the process belongs to an authorized deployment.\n"
                        "3. If confirmed unauthorized, terminate the process from Process Monitor (Admin)."
                    ),
                    dedupe_key=f"proc:{p['pid']}:{p['risk_level']}",
                    cooldown_seconds=90,
                    metadata={"pid": p["pid"], "score": p["risk_score"], "reasons": p["reasons"]},
                )

        # 3. Resource anomaly detection
        anomalies = self.anomaly_detector.evaluate(sys_snap, processes, settings, db_path=self.db_path)
        for anom in anomalies:
            self.alert_manager.emit_alert(
                title=f"Resource Anomaly: {anom['metric_type'].upper()} Spike",
                description=anom["description"],
                severity=anom["severity"],
                source="Resource Anomaly",
                related_entity=anom.get("process_name") or "host-system",
                recommended_steps=(
                    "1. Check Resource Analytics and top CPU/RAM consumers in Process Monitor.\n"
                    "2. Compare current usage against historical baseline mean and p95.\n"
                    "3. Investigate whether runaway tasks or unauthorized workloads started recently."
                ),
                dedupe_key=f"anom:{anom['metric_type']}:{anom.get('pid') or 'sys'}",
                cooldown_seconds=60,
                metadata=anom,
            )

        # 4. Network monitoring
        net_data: dict[str, Any] = {}
        if settings.get("network_monitor_enabled", True):
            net_data = self.network_monitor.collect()
            insert_network_snapshot(net_data["snapshot"], db_path=self.db_path)
            notable_conns = [
                c
                for c in net_data["connections"]
                if c["is_suspicious"] or c["status"] == "ESTABLISHED"
            ][:30]
            insert_network_connection_records(notable_conns, db_path=self.db_path)
            for sc in [c for c in net_data["connections"] if c["is_suspicious"]]:
                self.alert_manager.emit_alert(
                    title=f"Suspicious Network Activity ({sc['protocol']} :{sc['remote_port'] or sc['local_port']})",
                    description=(
                        f"{sc['reason']}. Local {sc['local_addr']}:{sc['local_port']} -> "
                        f"Remote {sc['remote_addr']}:{sc['remote_port']} "
                        f"(Process: {sc['process_name'] or 'unknown'}, PID: {sc['pid']})."
                    ),
                    severity="High",
                    source="Network Monitor",
                    related_entity=f"{sc['process_name']} (PID {sc['pid']})",
                    recommended_steps=(
                        "1. Verify the owning PID and binary path in Process Monitor.\n"
                        "2. Check if the destination IP/port is an authorized service.\n"
                        "3. Block unauthorized egress/ingress at host firewall (ufw/iptables) if needed."
                    ),
                    dedupe_key=f"net:{sc['pid']}:{sc['local_port']}:{sc['remote_addr']}:{sc['remote_port']}",
                    cooldown_seconds=120,
                    metadata=sc,
                )

        with self._lock:
            self._latest_system = sys_snap
            self._latest_processes = processes
            self._latest_network = net_data
            self._latest_anomalies = anomalies

        if self.socketio:
            try:
                self.socketio.emit(
                    "telemetry_update",
                    {
                        "system": sys_snap,
                        "network_snapshot": net_data.get("snapshot", {}),
                        "top_risky_processes": [
                            {
                                "pid": p["pid"],
                                "name": p["name"],
                                "cpu_percent": p["cpu_percent"],
                                "memory_percent": p["memory_percent"],
                                "risk_score": p["risk_score"],
                                "risk_level": p["risk_level"],
                            }
                            for p in processes[:8]
                        ],
                        "anomalies_count": len(anomalies),
                    },
                )
            except Exception:
                pass

        return {"system": sys_snap, "process_count": len(processes), "anomalies": len(anomalies)}

    def get_latest_system(self) -> dict[str, Any]:
        with self._lock:
            if not self._latest_system:
                self._latest_system = self.system_monitor.collect_snapshot()
            return dict(self._latest_system)

    def get_latest_processes(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._latest_processes)

    def get_latest_network(self) -> dict[str, Any]:
        with self._lock:
            if not self._latest_network:
                self._latest_network = self.network_monitor.collect()
            return dict(self._latest_network)

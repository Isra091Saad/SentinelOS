"""Resource anomaly detection module with baseline statistics and spike detection."""

from collections import deque
import math
from typing import Any

from backend.database.models import insert_resource_anomaly


def compute_stats(values: list[float]) -> tuple[float, float, float]:
    """Compute (mean, stddev, p95) for a numeric sequence."""
    if not values:
        return 0.0, 0.0, 0.0
    n = len(values)
    mean = sum(values) / n
    variance = sum((v - mean) ** 2 for v in values) / max(1, n)
    stddev = math.sqrt(variance)
    sorted_vals = sorted(values)
    p95_idx = min(n - 1, max(0, int(math.ceil(0.95 * n)) - 1))
    return round(mean, 2), round(stddev, 2), round(sorted_vals[p95_idx], 2)


class ResourceAnomalyDetector:
    """Tracks historical CPU/RAM baselines and flags threshold breaches or sudden spikes."""

    def __init__(self, window_size: int = 120) -> None:
        self._cpu_history: deque[float] = deque(maxlen=window_size)
        self._ram_history: deque[float] = deque(maxlen=window_size)
        self._prev_process_usage: dict[int, tuple[float, float]] = {}

    def seed_from_history(self, metrics: list[dict[str, Any]]) -> None:
        """Warm the rolling baseline window from persisted SQLite system_metrics."""
        for m in metrics[-120:]:
            self._cpu_history.append(float(m.get("cpu_percent", 0.0)))
            self._ram_history.append(float(m.get("ram_percent", 0.0)))

    def get_baseline_summary(self) -> dict[str, Any]:
        """Return current baseline statistics for CPU and RAM."""
        cpu_vals = list(self._cpu_history)
        ram_vals = list(self._ram_history)
        cpu_mean, cpu_std, cpu_p95 = compute_stats(cpu_vals)
        ram_mean, ram_std, ram_p95 = compute_stats(ram_vals)
        return {
            "sample_count": len(cpu_vals),
            "cpu": {
                "mean": cpu_mean,
                "stddev": cpu_std,
                "p95": cpu_p95,
                "latest": cpu_vals[-1] if cpu_vals else 0.0,
            },
            "ram": {
                "mean": ram_mean,
                "stddev": ram_std,
                "p95": ram_p95,
                "latest": ram_vals[-1] if ram_vals else 0.0,
            },
        }

    def evaluate(
        self,
        snapshot: dict[str, Any],
        processes: list[dict[str, Any]],
        settings: dict[str, Any],
        db_path: str | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate current snapshot & processes against baselines and configured thresholds."""
        anomalies: list[dict[str, Any]] = []
        cpu_val = float(snapshot.get("cpu_percent", 0.0))
        ram_val = float(snapshot.get("ram_percent", 0.0))
        cpu_thresh = float(settings.get("cpu_alert_threshold", 85.0))
        ram_thresh = float(settings.get("ram_alert_threshold", 85.0))
        z_thresh = float(settings.get("anomaly_z_threshold", 2.5))
        ts = snapshot.get("timestamp")

        cpu_mean, cpu_std, _ = compute_stats(list(self._cpu_history))
        ram_mean, ram_std, _ = compute_stats(list(self._ram_history))

        # Check system CPU anomaly (only compute z-score once at least 8 samples exist)
        cpu_z = round((cpu_val - cpu_mean) / max(cpu_std, 2.0), 2) if len(self._cpu_history) >= 8 else 0.0
        if cpu_val >= cpu_thresh or (len(self._cpu_history) >= 12 and cpu_z >= z_thresh and cpu_val >= 45.0):
            severity = "Critical" if cpu_val >= 95.0 else ("High" if cpu_val >= cpu_thresh else "Medium")
            reason = (
                f"System CPU at {cpu_val:.1f}% exceeded threshold ({cpu_thresh:.0f}%)"
                if cpu_val >= cpu_thresh
                else f"System CPU spiked to {cpu_val:.1f}% (z={cpu_z:.2f} vs baseline mean {cpu_mean:.1f}%)"
            )
            record = {
                "timestamp": ts,
                "metric_type": "cpu",
                "current_value": cpu_val,
                "baseline_mean": cpu_mean,
                "baseline_stddev": cpu_std,
                "threshold": cpu_thresh,
                "z_score": cpu_z,
                "pid": None,
                "process_name": "system",
                "description": reason,
                "severity": severity,
            }
            insert_resource_anomaly(record, db_path=db_path)
            anomalies.append(record)

        # Check system RAM anomaly
        ram_z = round((ram_val - ram_mean) / max(ram_std, 1.5), 2) if len(self._ram_history) >= 8 else 0.0
        if ram_val >= ram_thresh or (len(self._ram_history) >= 12 and ram_z >= z_thresh and ram_val >= 60.0):
            severity = "Critical" if ram_val >= 95.0 else ("High" if ram_val >= ram_thresh else "Medium")
            reason = (
                f"System RAM at {ram_val:.1f}% exceeded threshold ({ram_thresh:.0f}%)"
                if ram_val >= ram_thresh
                else f"System RAM jumped to {ram_val:.1f}% (z={ram_z:.2f} vs baseline mean {ram_mean:.1f}%)"
            )
            record = {
                "timestamp": ts,
                "metric_type": "ram",
                "current_value": ram_val,
                "baseline_mean": ram_mean,
                "baseline_stddev": ram_std,
                "threshold": ram_thresh,
                "z_score": ram_z,
                "pid": None,
                "process_name": "system",
                "description": reason,
                "severity": severity,
            }
            insert_resource_anomaly(record, db_path=db_path)
            anomalies.append(record)

        # Check sudden per-process resource spikes
        current_proc_map: dict[int, tuple[float, float]] = {}
        for p in processes:
            pid = int(p["pid"])
            p_cpu = float(p.get("cpu_percent", 0.0))
            p_ram = float(p.get("memory_percent", 0.0))
            current_proc_map[pid] = (p_cpu, p_ram)
            if pid in self._prev_process_usage:
                prev_cpu, prev_ram = self._prev_process_usage[pid]
                cpu_delta = p_cpu - prev_cpu
                ram_delta = p_ram - prev_ram
                if cpu_delta >= 45.0 and p_cpu >= 50.0:
                    record = {
                        "timestamp": ts,
                        "metric_type": "process_cpu_spike",
                        "current_value": p_cpu,
                        "baseline_mean": prev_cpu,
                        "baseline_stddev": 0.0,
                        "threshold": 45.0,
                        "z_score": round(cpu_delta / 10.0, 2),
                        "pid": pid,
                        "process_name": p["name"],
                        "description": (
                            f"Process '{p['name']}' (PID {pid}) surged +{cpu_delta:.1f}% CPU "
                            f"(from {prev_cpu:.1f}% to {p_cpu:.1f}%)."
                        ),
                        "severity": "High" if p_cpu >= 80.0 else "Medium",
                    }
                    insert_resource_anomaly(record, db_path=db_path)
                    anomalies.append(record)
                elif ram_delta >= 15.0 and p_ram >= 20.0:
                    record = {
                        "timestamp": ts,
                        "metric_type": "process_ram_spike",
                        "current_value": p_ram,
                        "baseline_mean": prev_ram,
                        "baseline_stddev": 0.0,
                        "threshold": 15.0,
                        "z_score": round(ram_delta / 5.0, 2),
                        "pid": pid,
                        "process_name": p["name"],
                        "description": (
                            f"Process '{p['name']}' (PID {pid}) increased RAM by +{ram_delta:.1f}% "
                            f"(from {prev_ram:.1f}% to {p_ram:.1f}%)."
                        ),
                        "severity": "High" if p_ram >= 40.0 else "Medium",
                    }
                    insert_resource_anomaly(record, db_path=db_path)
                    anomalies.append(record)

        self._prev_process_usage = current_proc_map
        self._cpu_history.append(cpu_val)
        self._ram_history.append(ram_val)
        return anomalies

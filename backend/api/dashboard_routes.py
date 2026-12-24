"""Dashboard aggregation endpoint combining live telemetry and SQLite security posture."""

from collections import defaultdict
from flask import Blueprint, current_app, jsonify

from backend.auth.security import login_required
from backend.database.models import (
    get_alert_counts_by_severity,
    get_system_metrics_history,
    list_alerts,
    list_fim_events,
    list_network_snapshots,
    list_resource_anomalies,
)

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


@dashboard_bp.get("/overview")
@login_required
def get_overview():
    orchestrator = current_app.extensions["orchestrator"]
    db_path = current_app.config.get("DB_PATH")

    sys_snap = orchestrator.get_latest_system()
    processes = orchestrator.get_latest_processes()
    net_data = orchestrator.get_latest_network()

    alert_counts = get_alert_counts_by_severity(db_path=db_path)
    recent_alerts = list_alerts(limit=10, db_path=db_path)
    all_recent_alerts = list_alerts(limit=200, db_path=db_path)
    fim_events = list_fim_events(limit=50, db_path=db_path)
    anomalies = list_resource_anomalies(limit=50, db_path=db_path)
    metrics_history = get_system_metrics_history(limit=60, db_path=db_path)
    net_history = list_network_snapshots(limit=60, db_path=db_path)

    high_risk_procs = [
        p for p in processes if p.get("risk_level") in ("High Risk", "Critical Risk")
    ]
    medium_plus_procs = [p for p in processes if p.get("risk_score", 0) >= 30]

    # Compute transparent security posture score (0-100)
    open_critical = sum(1 for a in all_recent_alerts if a["status"] != "Resolved" and a["severity"] == "Critical")
    open_high = sum(1 for a in all_recent_alerts if a["status"] != "Resolved" and a["severity"] == "High")
    penalty = min(85, open_critical * 20 + open_high * 10 + len(high_risk_procs) * 8)
    security_score = max(10, 100 - penalty)

    if open_critical > 0 or len(high_risk_procs) >= 3:
        posture_status = "Critical"
    elif open_high > 0 or len(high_risk_procs) > 0:
        posture_status = "Elevated"
    elif alert_counts["open"] > 0:
        posture_status = "Guarded"
    else:
        posture_status = "Secure"

    # Group security events over time (by minute bucket) for chart
    timeline_buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"time": "", "alerts": 0, "fim": 0, "anomalies": 0}
    )
    for a in all_recent_alerts:
        bucket = a["timestamp"][11:16]
        timeline_buckets[bucket]["time"] = bucket
        timeline_buckets[bucket]["alerts"] += 1
    for f in fim_events:
        bucket = f["timestamp"][11:16]
        timeline_buckets[bucket]["time"] = bucket
        timeline_buckets[bucket]["fim"] += 1
    for an in anomalies:
        bucket = an["timestamp"][11:16]
        timeline_buckets[bucket]["time"] = bucket
        timeline_buckets[bucket]["anomalies"] += 1

    events_timeline = sorted(timeline_buckets.values(), key=lambda x: x["time"])[-20:]

    severity_distribution = [
        {"name": "Critical", "value": alert_counts["Critical"], "color": "#ef4444"},
        {"name": "High", "value": alert_counts["High"], "color": "#f97316"},
        {"name": "Medium", "value": alert_counts["Medium"], "color": "#eab308"},
        {"name": "Low", "value": alert_counts["Low"], "color": "#06b6d4"},
        {"name": "Informational", "value": alert_counts["Informational"], "color": "#64748b"},
    ]

    return jsonify(
        {
            "system": sys_snap,
            "network_snapshot": net_data.get("snapshot", {}),
            "security": {
                "total_alerts": alert_counts["total"],
                "open_alerts": alert_counts["open"],
                "critical_threats": alert_counts["Critical"],
                "high_risk_processes": len(high_risk_procs),
                "suspicious_activities": len(medium_plus_procs),
                "file_integrity_violations": len(fim_events),
                "resource_anomalies": len(anomalies),
                "security_score": security_score,
                "posture_status": posture_status,
            },
            "charts": {
                "resource_history": [
                    {
                        "time": m["timestamp"][11:19],
                        "cpu": m["cpu_percent"],
                        "ram": m["ram_percent"],
                        "disk": m["disk_percent"],
                    }
                    for m in metrics_history
                ],
                "network_history": [
                    {
                        "time": n["timestamp"][11:19],
                        "sent_kbps": n["send_rate_kbps"],
                        "recv_kbps": n["recv_rate_kbps"],
                    }
                    for n in net_history
                ],
                "events_timeline": events_timeline,
                "severity_distribution": severity_distribution,
            },
            "recent_alerts": recent_alerts,
            "top_risky_processes": processes[:8],
        }
    )

"""Resource analytics and anomaly detection API routes."""

from flask import Blueprint, current_app, jsonify, request

from backend.auth.security import login_required
from backend.database.models import (
    get_all_settings,
    get_system_metrics_history,
    list_resource_anomalies,
)

analytics_bp = Blueprint("analytics", __name__, url_prefix="/api/analytics")


@analytics_bp.get("/overview")
@login_required
def get_analytics_overview():
    orchestrator = current_app.extensions["orchestrator"]
    db_path = current_app.config.get("DB_PATH")
    limit = min(300, max(20, int(request.args.get("limit", 120))))

    settings = get_all_settings(db_path=db_path)
    history = get_system_metrics_history(limit=limit, db_path=db_path)
    anomalies = list_resource_anomalies(limit=100, db_path=db_path)
    baseline = orchestrator.anomaly_detector.get_baseline_summary()
    top_consumers = sorted(
        orchestrator.get_latest_processes(),
        key=lambda p: p["cpu_percent"] + p["memory_percent"],
        reverse=True,
    )[:10]

    return jsonify(
        {
            "baseline": baseline,
            "thresholds": {
                "cpu_alert_threshold": settings.get("cpu_alert_threshold", 85.0),
                "ram_alert_threshold": settings.get("ram_alert_threshold", 85.0),
                "anomaly_z_threshold": settings.get("anomaly_z_threshold", 2.5),
            },
            "history": [
                {
                    "timestamp": m["timestamp"],
                    "time": m["timestamp"][11:19],
                    "cpu": m["cpu_percent"],
                    "ram": m["ram_percent"],
                    "disk": m["disk_percent"],
                    "load_1m": m["load_1m"],
                }
                for m in history
            ],
            "anomalies": anomalies,
            "top_consumers": top_consumers,
        }
    )

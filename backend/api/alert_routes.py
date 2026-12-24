"""Security alert management and triage API routes."""

from flask import Blueprint, current_app, g, jsonify, request

from backend.auth.security import login_required
from backend.database.models import (
    get_alert_counts_by_severity,
    list_alerts,
    update_alert_status,
)

alert_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@alert_bp.get("")
@login_required
def get_alerts():
    db_path = current_app.config.get("DB_PATH")
    severity = request.args.get("severity", "All")
    status = request.args.get("status", "All")
    search = request.args.get("search", "").strip()
    limit = min(500, max(10, int(request.args.get("limit", 200))))

    alerts = list_alerts(
        limit=limit,
        severity=severity,
        status=status,
        search=search or None,
        db_path=db_path,
    )
    counts = get_alert_counts_by_severity(db_path=db_path)
    return jsonify({"alerts": alerts, "counts": counts})


@alert_bp.post("/<int:alert_id>/acknowledge")
@login_required
def acknowledge_alert(alert_id: int):
    db_path = current_app.config.get("DB_PATH")
    updated = update_alert_status(
        alert_id=alert_id,
        status="Acknowledged",
        actor=g.current_user["username"],
        db_path=db_path,
    )
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"alert": updated, "message": "Alert acknowledged."})


@alert_bp.post("/<int:alert_id>/resolve")
@login_required
def resolve_alert(alert_id: int):
    db_path = current_app.config.get("DB_PATH")
    updated = update_alert_status(
        alert_id=alert_id,
        status="Resolved",
        actor=g.current_user["username"],
        db_path=db_path,
    )
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"alert": updated, "message": "Alert resolved."})

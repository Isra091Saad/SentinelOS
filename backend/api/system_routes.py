"""System monitoring API routes."""

from flask import Blueprint, current_app, jsonify, request

from backend.auth.security import login_required
from backend.database.models import get_system_metrics_history

system_bp = Blueprint("system", __name__, url_prefix="/api/system")


@system_bp.get("/live")
@login_required
def get_live_system():
    orchestrator = current_app.extensions["orchestrator"]
    return jsonify({"system": orchestrator.get_latest_system()})


@system_bp.get("/history")
@login_required
def get_system_history():
    limit = min(500, max(10, int(request.args.get("limit", 120))))
    db_path = current_app.config.get("DB_PATH")
    rows = get_system_metrics_history(limit=limit, db_path=db_path)
    return jsonify({"history": rows})


@system_bp.post("/refresh")
@login_required
def force_refresh():
    orchestrator = current_app.extensions["orchestrator"]
    result = orchestrator.run_cycle()
    return jsonify({"message": "Monitoring cycle executed.", "result": result})

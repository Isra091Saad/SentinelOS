"""Persistent system and detection configuration API routes."""

from flask import Blueprint, current_app, g, jsonify, request

from backend.auth.security import login_required, role_required
from backend.database.models import get_all_settings, save_settings

settings_bp = Blueprint("settings", __name__, url_prefix="/api/settings")


@settings_bp.get("")
@login_required
def get_settings():
    db_path = current_app.config.get("DB_PATH")
    return jsonify({"settings": get_all_settings(db_path=db_path)})


@settings_bp.put("")
@role_required("admin")
def update_settings():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    # Validate numeric ranges cleanly
    validated: dict = {}
    if "monitoring_interval_sec" in data:
        val = int(data["monitoring_interval_sec"])
        if not (2 <= val <= 60):
            return jsonify({"error": "monitoring_interval_sec must be between 2 and 60."}), 400
        validated["monitoring_interval_sec"] = val

    for key in ("cpu_alert_threshold", "ram_alert_threshold", "process_cpu_threshold", "process_ram_threshold"):
        if key in data:
            val = float(data[key])
            if not (10.0 <= val <= 100.0):
                return jsonify({"error": f"{key} must be between 10 and 100."}), 400
            validated[key] = val

    if "anomaly_z_threshold" in data:
        val = float(data["anomaly_z_threshold"])
        if not (1.0 <= val <= 10.0):
            return jsonify({"error": "anomaly_z_threshold must be between 1.0 and 10.0."}), 400
        validated["anomaly_z_threshold"] = val

    for passthrough in (
        "fim_enabled",
        "fim_max_files_per_dir",
        "network_monitor_enabled",
        "alert_min_severity",
        "auto_report_enabled",
        "auto_report_interval_hours",
        "notifications_websocket",
        "notifications_sound",
        "process_rules",
        "risk_thresholds",
        "allowlisted_processes",
        "suspicious_temp_dirs",
    ):
        if passthrough in data:
            validated[passthrough] = data[passthrough]

    db_path = current_app.config.get("DB_PATH")
    updated = save_settings(validated, updated_by=g.current_user["username"], db_path=db_path)

    # Reload FIM if toggle changed
    if "fim_enabled" in validated:
        orchestrator = current_app.extensions["orchestrator"]
        orchestrator.fim_monitor.reload()

    return jsonify({"settings": updated, "message": "Configuration saved successfully."})

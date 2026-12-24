"""File Integrity Monitoring (FIM) API routes."""

from flask import Blueprint, current_app, g, jsonify, request

from backend.auth.security import login_required, role_required
from backend.database.models import (
    add_fim_directory,
    list_fim_baseline_files,
    list_fim_directories,
    list_fim_events,
    remove_fim_directory,
)
from backend.services.file_integrity import FileIntegrityMonitor

integrity_bp = Blueprint("integrity", __name__, url_prefix="/api/integrity")


@integrity_bp.get("/overview")
@login_required
def get_integrity_overview():
    orchestrator = current_app.extensions["orchestrator"]
    db_path = current_app.config.get("DB_PATH")
    event_type = request.args.get("event_type", "All")

    dirs = list_fim_directories(db_path=db_path)
    events = list_fim_events(limit=150, event_type=event_type, db_path=db_path)
    baseline = list_fim_baseline_files(limit=200, db_path=db_path)

    return jsonify(
        {
            "watcher_running": orchestrator.fim_monitor.is_running,
            "directories": dirs,
            "events": events,
            "baseline_files": baseline,
            "total_baseline_files": sum(int(d.get("file_count", 0)) for d in dirs),
        }
    )


@integrity_bp.post("/directories")
@role_required("admin")
def add_directory():
    data = request.get_json(silent=True) or {}
    path = (data.get("path") or "").strip()
    recursive = bool(data.get("recursive", False))

    ok, msg = FileIntegrityMonitor.is_safe_directory(path)
    if not ok:
        return jsonify({"error": msg}), 400

    db_path = current_app.config.get("DB_PATH")
    record = add_fim_directory(
        path=path,
        recursive=recursive,
        added_by=g.current_user["username"],
        db_path=db_path,
    )
    orchestrator = current_app.extensions["orchestrator"]
    scan_res = orchestrator.fim_monitor.scan_directory_baseline(record, verify_only=False)
    orchestrator.fim_monitor.start()

    return jsonify({"directory": record, "scan": scan_res}), 201


@integrity_bp.delete("/directories/<int:dir_id>")
@role_required("admin")
def delete_directory(dir_id: int):
    db_path = current_app.config.get("DB_PATH")
    if not remove_fim_directory(dir_id, db_path=db_path):
        return jsonify({"error": "Monitored directory not found."}), 404
    orchestrator = current_app.extensions["orchestrator"]
    orchestrator.fim_monitor.start()
    return jsonify({"message": "Directory removed from monitoring."})


@integrity_bp.post("/scan")
@login_required
def trigger_scan():
    orchestrator = current_app.extensions["orchestrator"]
    results = orchestrator.fim_monitor.initialize_all_baselines(verify_only=True)
    return jsonify({"message": "Baseline verification scan completed.", "results": results})

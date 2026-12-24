"""Process monitoring and threat detection API routes."""

from flask import Blueprint, current_app, g, jsonify, request

from backend.auth.security import login_required, role_required
from backend.database.models import get_all_settings, list_process_events
from backend.services.process_detector import ProcessMonitorEngine

process_bp = Blueprint("processes", __name__, url_prefix="/api")


@process_bp.get("/processes")
@login_required
def list_live_processes():
    orchestrator = current_app.extensions["orchestrator"]
    processes = orchestrator.get_latest_processes()

    search = (request.args.get("search") or "").strip().lower()
    risk_level = (request.args.get("risk_level") or "All").strip()
    sort_by = (request.args.get("sort_by") or "risk_score").strip()
    limit = min(500, max(10, int(request.args.get("limit", 150))))

    if search:
        processes = [
            p
            for p in processes
            if search in str(p["pid"])
            or search in p["name"].lower()
            or search in (p.get("exe_path") or "").lower()
            or search in (p.get("username") or "").lower()
            or search in (p.get("cmdline") or "").lower()
        ]

    if risk_level != "All":
        processes = [p for p in processes if p.get("risk_level") == risk_level]

    reverse = True
    if sort_by == "pid":
        processes.sort(key=lambda p: p["pid"])
    elif sort_by == "name":
        processes.sort(key=lambda p: p["name"].lower())
    elif sort_by == "cpu":
        processes.sort(key=lambda p: p["cpu_percent"], reverse=reverse)
    elif sort_by == "memory":
        processes.sort(key=lambda p: p["memory_percent"], reverse=reverse)
    else:
        processes.sort(key=lambda p: (p["risk_score"], p["cpu_percent"]), reverse=reverse)

    return jsonify(
        {
            "total_count": len(processes),
            "processes": processes[:limit],
        }
    )


@process_bp.get("/processes/<int:pid>")
@login_required
def get_process_detail(pid: int):
    orchestrator = current_app.extensions["orchestrator"]
    processes = orchestrator.get_latest_processes()
    target = next((p for p in processes if p["pid"] == pid), None)
    if not target:
        return jsonify({"error": f"Process PID {pid} not found in latest snapshot."}), 404
    children = [
        {"pid": p["pid"], "name": p["name"], "risk_level": p["risk_level"]}
        for p in processes
        if p.get("ppid") == pid
    ]
    return jsonify({"process": target, "children": children})


@process_bp.post("/processes/<int:pid>/terminate")
@role_required("admin")
def terminate_process(pid: int):
    data = request.get_json(silent=True) or {}
    if data.get("confirm") is not True:
        return jsonify({"error": "Explicit administrator confirmation is required."}), 400

    ok, msg = ProcessMonitorEngine.terminate_process(pid)
    orchestrator = current_app.extensions["orchestrator"]
    if ok:
        orchestrator.alert_manager.emit_alert(
            title=f"Admin Terminated Process PID {pid}",
            description=f"{msg} Action authorized by administrator '{g.current_user['username']}'.",
            severity="Informational",
            source="Process Engine",
            related_entity=f"PID {pid}",
            recommended_steps="Verify system stability and document incident response action.",
        )
        orchestrator.run_cycle()
        return jsonify({"message": msg})
    return jsonify({"error": msg}), 400


@process_bp.get("/threats/detections")
@login_required
def get_threat_detections():
    orchestrator = current_app.extensions["orchestrator"]
    db_path = current_app.config.get("DB_PATH")
    settings = get_all_settings(db_path=db_path)

    live_processes = orchestrator.get_latest_processes()
    flagged_live = [p for p in live_processes if p["risk_score"] > 0]
    history = list_process_events(
        limit=100,
        risk_level=request.args.get("risk_level"),
        db_path=db_path,
    )

    counts = {"Low Risk": 0, "Medium Risk": 0, "High Risk": 0, "Critical Risk": 0}
    for p in live_processes:
        rl = p.get("risk_level", "Low Risk")
        if rl in counts:
            counts[rl] += 1

    return jsonify(
        {
            "live_flagged": flagged_live,
            "history": history,
            "distribution": counts,
            "rules": settings.get("process_rules", {}),
            "risk_thresholds": settings.get("risk_thresholds", {}),
            "allowlisted_processes": settings.get("allowlisted_processes", []),
        }
    )

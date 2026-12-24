"""Network activity and active socket monitoring API routes."""

from flask import Blueprint, current_app, jsonify, request

from backend.auth.security import login_required
from backend.database.models import (
    list_network_connection_history,
    list_network_snapshots,
)

network_bp = Blueprint("network", __name__, url_prefix="/api/network")


@network_bp.get("/overview")
@login_required
def get_network_overview():
    orchestrator = current_app.extensions["orchestrator"]
    db_path = current_app.config.get("DB_PATH")
    status_filter = (request.args.get("status") or "All").strip()
    search = (request.args.get("search") or "").strip().lower()

    live = orchestrator.get_latest_network()
    connections = live.get("connections", [])
    if status_filter != "All":
        if status_filter == "SUSPICIOUS":
            connections = [c for c in connections if c.get("is_suspicious")]
        else:
            connections = [c for c in connections if c.get("status") == status_filter]
    if search:
        connections = [
            c
            for c in connections
            if search in (c.get("local_addr") or "").lower()
            or search in (c.get("remote_addr") or "").lower()
            or search in (c.get("process_name") or "").lower()
            or search in str(c.get("local_port", ""))
            or search in str(c.get("remote_port", ""))
        ]

    snapshots = list_network_snapshots(limit=90, db_path=db_path)
    history = list_network_connection_history(limit=100, db_path=db_path)

    return jsonify(
        {
            "snapshot": live.get("snapshot", {}),
            "interfaces": live.get("interfaces", []),
            "connections": connections,
            "permission_limited": live.get("permission_limited", False),
            "inspection_scope": live.get("inspection_scope", ""),
            "traffic_history": [
                {
                    "time": s["timestamp"][11:19],
                    "sent_kbps": s["send_rate_kbps"],
                    "recv_kbps": s["recv_rate_kbps"],
                    "active": s["active_connections"],
                }
                for s in snapshots
            ],
            "connection_history": history,
        }
    )

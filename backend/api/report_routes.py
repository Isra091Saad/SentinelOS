"""Security report preview and PDF/CSV/JSON export API routes."""

from flask import Blueprint, Response, current_app, g, jsonify, request

from backend.auth.security import login_required
from backend.database.models import list_report_history
from backend.reporting.report_generator import (
    build_report_payload,
    export_report_csv,
    export_report_pdf,
    record_report_export,
)

report_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@report_bp.get("/preview")
@login_required
def preview_report():
    orchestrator = current_app.extensions["orchestrator"]
    db_path = current_app.config.get("DB_PATH")
    start_date = (request.args.get("start_date") or "").strip() or None
    end_date = (request.args.get("end_date") or "").strip() or None

    payload = build_report_payload(
        system_snapshot=orchestrator.get_latest_system(),
        start_date=start_date,
        end_date=end_date,
        generated_by=g.current_user["username"],
        db_path=db_path,
    )
    return jsonify({"report": payload})


@report_bp.get("/export")
@login_required
def export_report():
    orchestrator = current_app.extensions["orchestrator"]
    db_path = current_app.config.get("DB_PATH")
    fmt = (request.args.get("format") or "json").strip().lower()
    start_date = (request.args.get("start_date") or "").strip() or None
    end_date = (request.args.get("end_date") or "").strip() or None

    if fmt not in ("json", "csv", "pdf"):
        return jsonify({"error": "Unsupported format. Use pdf, csv, or json."}), 400

    payload = build_report_payload(
        system_snapshot=orchestrator.get_latest_system(),
        start_date=start_date,
        end_date=end_date,
        generated_by=g.current_user["username"],
        db_path=db_path,
    )
    record_report_export(payload, fmt, g.current_user["username"], db_path=db_path)

    if fmt == "json":
        import json

        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename={payload['report_uid']}.json"},
        )
    if fmt == "csv":
        csv_text = export_report_csv(payload)
        return Response(
            csv_text,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={payload['report_uid']}.csv"},
        )

    pdf_bytes = export_report_pdf(payload)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={payload['report_uid']}.pdf"},
    )


@report_bp.get("/history")
@login_required
def report_history():
    db_path = current_app.config.get("DB_PATH")
    return jsonify({"history": list_report_history(limit=50, db_path=db_path)})

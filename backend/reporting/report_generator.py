"""Security report builder supporting JSON, CSV, and PDF exports."""

import csv
from datetime import datetime, timezone
import io
import json
import secrets
from typing import Any

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from backend.database.models import (
    get_system_metrics_history,
    insert_report_record,
    list_alerts,
    list_fim_events,
    list_network_snapshots,
    list_process_events,
    list_resource_anomalies,
)


def build_report_payload(
    system_snapshot: dict[str, Any],
    start_date: str | None = None,
    end_date: str | None = None,
    generated_by: str = "admin",
    db_path: str | None = None,
) -> dict[str, Any]:
    """Assemble an aggregated security report from persisted SQLite telemetry."""
    metrics = get_system_metrics_history(
        limit=500, start_date=start_date, end_date=end_date, db_path=db_path
    )
    processes = list_process_events(
        limit=200, start_date=start_date, end_date=end_date, db_path=db_path
    )
    anomalies = list_resource_anomalies(
        limit=200, start_date=start_date, end_date=end_date, db_path=db_path
    )
    fim_events = list_fim_events(
        limit=200, start_date=start_date, end_date=end_date, db_path=db_path
    )
    net_snaps = list_network_snapshots(
        limit=300, start_date=start_date, end_date=end_date, db_path=db_path
    )
    alerts = list_alerts(
        limit=300, start_date=start_date, end_date=end_date, db_path=db_path
    )

    cpu_vals = [float(m["cpu_percent"]) for m in metrics]
    ram_vals = [float(m["ram_percent"]) for m in metrics]
    cpu_stats = {
        "samples": len(cpu_vals),
        "avg": round(sum(cpu_vals) / len(cpu_vals), 2) if cpu_vals else 0.0,
        "max": round(max(cpu_vals), 2) if cpu_vals else 0.0,
        "min": round(min(cpu_vals), 2) if cpu_vals else 0.0,
    }
    ram_stats = {
        "samples": len(ram_vals),
        "avg": round(sum(ram_vals) / len(ram_vals), 2) if ram_vals else 0.0,
        "max": round(max(ram_vals), 2) if ram_vals else 0.0,
        "min": round(min(ram_vals), 2) if ram_vals else 0.0,
    }

    sev_dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for a in alerts:
        sev = a.get("severity", "Informational")
        if sev in sev_dist:
            sev_dist[sev] += 1

    risk_dist = {"Critical Risk": 0, "High Risk": 0, "Medium Risk": 0, "Low Risk": 0}
    for p in processes:
        rl = p.get("risk_level", "Low Risk")
        if rl in risk_dist:
            risk_dist[rl] += 1

    avg_send = (
        round(sum(float(n["send_rate_kbps"]) for n in net_snaps) / len(net_snaps), 2)
        if net_snaps
        else 0.0
    )
    avg_recv = (
        round(sum(float(n["recv_rate_kbps"]) for n in net_snaps) / len(net_snaps), 2)
        if net_snaps
        else 0.0
    )

    recommendations = []
    if sev_dist["Critical"] > 0 or sev_dist["High"] > 0:
        recommendations.append(
            "Immediately triage all Open Critical and High severity alerts in the Security Alerts console."
        )
    if risk_dist["Critical Risk"] > 0 or risk_dist["High Risk"] > 0:
        recommendations.append(
            "Audit High/Critical risk processes running from temporary or writable directories and validate binary signatures."
        )
    if fim_events:
        recommendations.append(
            "Review all SHA-256 File Integrity events against authorized maintenance or package-update windows."
        )
    if anomalies:
        recommendations.append(
            "Investigate CPU/RAM resource anomalies and adjust workload limits or alert thresholds if expected."
        )
    if not recommendations:
        recommendations.append(
            "System posture appears healthy within the selected period. Continue scheduled baseline scans and audits."
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    report_uid = f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(2).upper()}"

    return {
        "report_uid": report_uid,
        "generated_at": now_iso,
        "generated_by": generated_by,
        "date_range": {
            "start_date": start_date or "Beginning",
            "end_date": end_date or "Present",
        },
        "system_info": {
            "hostname": system_snapshot.get("hostname", "unknown"),
            "os": f"{system_snapshot.get('os', '')} {system_snapshot.get('os_release', '')}".strip(),
            "architecture": system_snapshot.get("architecture", ""),
            "uptime_seconds": system_snapshot.get("uptime_seconds", 0),
            "active_processes": system_snapshot.get("active_processes", 0),
        },
        "resource_summary": {
            "cpu": cpu_stats,
            "ram": ram_stats,
        },
        "process_summary": {
            "total_flagged_events": len(processes),
            "risk_distribution": risk_dist,
            "recent_detections": processes[:25],
        },
        "resource_anomalies": anomalies[:30],
        "file_integrity_events": fim_events[:30],
        "network_summary": {
            "samples": len(net_snaps),
            "avg_send_kbps": avg_send,
            "avg_recv_kbps": avg_recv,
            "max_active_connections": max(
                (int(n["active_connections"]) for n in net_snaps), default=0
            ),
            "suspicious_snapshots": sum(
                1 for n in net_snaps if int(n["suspicious_connections"]) > 0
            ),
        },
        "alerts_summary": {
            "total": len(alerts),
            "severity_distribution": sev_dist,
            "alerts": alerts[:50],
        },
        "recommendations": recommendations,
    }


def record_report_export(
    report: dict[str, Any], fmt: str, generated_by: str, db_path: str | None = None
) -> None:
    """Persist export metadata to report_history."""
    insert_report_record(
        {
            "report_uid": report["report_uid"],
            "title": f"SentinelOS Security Report ({fmt.upper()})",
            "format": fmt.upper(),
            "start_date": report["date_range"]["start_date"],
            "end_date": report["date_range"]["end_date"],
            "generated_by": generated_by,
            "summary": {
                "alerts_total": report["alerts_summary"]["total"],
                "critical": report["alerts_summary"]["severity_distribution"]["Critical"],
                "high": report["alerts_summary"]["severity_distribution"]["High"],
                "fim_events": len(report["file_integrity_events"]),
                "anomalies": len(report["resource_anomalies"]),
            },
        },
        db_path=db_path,
    )


def export_report_csv(report: dict[str, Any]) -> str:
    """Render report sections into a clean multi-section CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf)

    writer.writerow(["SentinelOS Security Report", report["report_uid"]])
    writer.writerow(["Generated At", report["generated_at"], "Generated By", report["generated_by"]])
    writer.writerow(["Hostname", report["system_info"]["hostname"], "OS", report["system_info"]["os"]])
    writer.writerow(["Date Range", report["date_range"]["start_date"], "to", report["date_range"]["end_date"]])
    writer.writerow([])

    writer.writerow(["=== Resource Summary ==="])
    writer.writerow(["Metric", "Samples", "Average %", "Max %", "Min %"])
    cpu = report["resource_summary"]["cpu"]
    ram = report["resource_summary"]["ram"]
    writer.writerow(["CPU", cpu["samples"], cpu["avg"], cpu["max"], cpu["min"]])
    writer.writerow(["RAM", ram["samples"], ram["avg"], ram["max"], ram["min"]])
    writer.writerow([])

    writer.writerow(["=== Security Alerts ==="])
    writer.writerow(["Alert ID", "Timestamp", "Severity", "Status", "Source", "Title", "Related Entity"])
    for a in report["alerts_summary"]["alerts"]:
        writer.writerow(
            [
                a.get("alert_uid", ""),
                a.get("timestamp", ""),
                a.get("severity", ""),
                a.get("status", ""),
                a.get("source", ""),
                a.get("title", ""),
                a.get("related_entity", ""),
            ]
        )
    writer.writerow([])

    writer.writerow(["=== Suspicious Process Events ==="])
    writer.writerow(["Timestamp", "PID", "Name", "User", "Risk Level", "Risk Score", "Executable"])
    for p in report["process_summary"]["recent_detections"]:
        writer.writerow(
            [
                p.get("timestamp", ""),
                p.get("pid", ""),
                p.get("name", ""),
                p.get("username", ""),
                p.get("risk_level", ""),
                p.get("risk_score", ""),
                p.get("exe_path", ""),
            ]
        )
    writer.writerow([])

    writer.writerow(["=== File Integrity Events ==="])
    writer.writerow(["Timestamp", "Type", "Severity", "File Path", "Details"])
    for f in report["file_integrity_events"]:
        writer.writerow(
            [
                f.get("timestamp", ""),
                f.get("event_type", ""),
                f.get("severity", ""),
                f.get("file_path", ""),
                f.get("details", ""),
            ]
        )

    return buf.getvalue()


def _ascii_safe(text: Any) -> str:
    """Normalize text for built-in PDF Helvetica font compatibility."""
    return str(text or "").encode("latin-1", errors="replace").decode("latin-1")


def export_report_pdf(report: dict[str, Any]) -> bytes:
    """Render a professional SOC PDF security report using fpdf2."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header banner
    pdf.set_fill_color(10, 17, 34)
    pdf.rect(0, 0, 210, 32, "F")
    pdf.set_text_color(0, 240, 255)
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_xy(12, 8)
    pdf.cell(0, 8, "SentinelOS Security Audit Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(203, 213, 225)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(12)
    pdf.cell(
        0,
        6,
        _ascii_safe(
            f"Report ID: {report['report_uid']}   |   Generated: {report['generated_at'][:19]}Z   |   By: {report['generated_by']}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.ln(14)
    pdf.set_text_color(15, 23, 42)

    def write_block(text: str, line_h: float = 5.5) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(
            pdf.epw,
            line_h,
            _ascii_safe(text),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    def section_title(title: str) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(14, 116, 144)
        pdf.cell(pdf.epw, 8, _ascii_safe(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_draw_color(203, 213, 225)
        pdf.line(10, pdf.get_y(), 200, pdf.get_y())
        pdf.ln(3)
        pdf.set_text_color(30, 41, 59)
        pdf.set_font("Helvetica", "", 9.5)

    # System info
    section_title("1. System & Scope")
    sys_info = report["system_info"]
    write_block(
        f"Hostname: {sys_info['hostname']}  |  OS: {sys_info['os']} ({sys_info['architecture']})\n"
        f"Range: {report['date_range']['start_date']} to {report['date_range']['end_date']}  |  "
        f"Active Processes: {sys_info['active_processes']}"
    )
    pdf.ln(3)

    # Resource Summary
    section_title("2. Resource & Network Summary")
    cpu = report["resource_summary"]["cpu"]
    ram = report["resource_summary"]["ram"]
    net = report["network_summary"]
    write_block(
        f"CPU Usage -> Avg: {cpu['avg']}%  |  Max: {cpu['max']}%  |  Samples: {cpu['samples']}\n"
        f"RAM Usage -> Avg: {ram['avg']}%  |  Max: {ram['max']}%  |  Samples: {ram['samples']}\n"
        f"Network -> Avg Tx: {net['avg_send_kbps']} KB/s  |  Avg Rx: {net['avg_recv_kbps']} KB/s  |  "
        f"Peak Active Connections: {net['max_active_connections']}"
    )
    pdf.ln(3)

    # Severity Distribution
    section_title("3. Threat & Alert Distribution")
    sev = report["alerts_summary"]["severity_distribution"]
    rdist = report["process_summary"]["risk_distribution"]
    write_block(
        f"Total Alerts: {report['alerts_summary']['total']} "
        f"(Critical: {sev['Critical']}, High: {sev['High']}, Medium: {sev['Medium']}, "
        f"Low: {sev['Low']}, Info: {sev['Informational']})\n"
        f"Flagged Processes: {report['process_summary']['total_flagged_events']} "
        f"(Critical Risk: {rdist['Critical Risk']}, High Risk: {rdist['High Risk']}, Medium Risk: {rdist['Medium Risk']})\n"
        f"Resource Anomalies: {len(report['resource_anomalies'])}  |  "
        f"File Integrity Events: {len(report['file_integrity_events'])}"
    )
    pdf.ln(3)

    # Top Alerts
    section_title("4. Recent Security Alerts")
    alerts = report["alerts_summary"]["alerts"][:15]
    if not alerts:
        pdf.cell(pdf.epw, 6, "No security alerts recorded in the selected window.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for a in alerts:
            write_block(f"[{a['severity']}] [{a['status']}] {a['alert_uid']} - {a['title']} ({a['source']})", 5.0)
    pdf.ln(3)

    # File Integrity Events
    section_title("5. File Integrity Events")
    fims = report["file_integrity_events"][:12]
    if not fims:
        pdf.cell(pdf.epw, 6, "No file integrity violations recorded.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for f in fims:
            write_block(f"[{f['severity']}] {f['event_type']} -> {f['file_path']}", 5.0)
    pdf.ln(3)

    # Recommendations
    section_title("6. Security Recommendations")
    for idx, rec in enumerate(report["recommendations"], start=1):
        write_block(f"{idx}. {rec}")

    out = pdf.output()
    return bytes(out)

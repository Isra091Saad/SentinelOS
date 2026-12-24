"""Tests for network monitoring and PDF/CSV/JSON report exports."""

import os
import tempfile

from backend.database.init_db import initialize_database
from backend.reporting.report_generator import (
    build_report_payload,
    export_report_csv,
    export_report_pdf,
)
from backend.services.alert_manager import AlertManager
from backend.services.network_monitor import NetworkMonitor


def test_network_monitor_and_report_exports():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "test.db")
        initialize_database(db_path=db_path)

        alerts = AlertManager(db_path=db_path)
        alerts.emit_alert(
            title="Test Alert",
            description="Sample verification alert",
            severity="High",
            source="Process Engine",
            related_entity="PID 999",
        )

        net = NetworkMonitor().collect()
        assert "snapshot" in net
        assert "deep packet inspection" in net["inspection_scope"].lower()

        report = build_report_payload(
            system_snapshot={
                "hostname": "sentinel-test",
                "os": "Linux",
                "os_release": "6.8.0",
                "architecture": "x86_64",
                "uptime_seconds": 3600,
                "active_processes": 120,
            },
            generated_by="admin",
            db_path=db_path,
        )
        assert report["alerts_summary"]["total"] >= 1

        csv_out = export_report_csv(report)
        assert "SentinelOS Security Report" in csv_out
        assert "Test Alert" in csv_out

        pdf_bytes = export_report_pdf(report)
        assert pdf_bytes.startswith(b"%PDF")

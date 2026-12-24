"""Tests for resource anomaly baseline and spike detection."""

import os
import tempfile

from backend.config import Config
from backend.database.init_db import initialize_database
from backend.services.anomaly_detector import ResourceAnomalyDetector


def test_resource_anomaly_threshold_and_process_spike():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "test.db")
        initialize_database(db_path=db_path)

        detector = ResourceAnomalyDetector()
        settings = dict(Config.DEFAULT_SETTINGS)
        settings["cpu_alert_threshold"] = 80.0

        # Seed normal baseline
        for i in range(10):
            detector.evaluate(
                {"timestamp": f"2026-12-12T10:00:{i:02d}Z", "cpu_percent": 15.0, "ram_percent": 35.0},
                [{"pid": 999, "name": "worker", "cpu_percent": 5.0, "memory_percent": 5.0}],
                settings,
                db_path=db_path,
            )

        # Trigger CPU threshold breach + process CPU spike
        anomalies = detector.evaluate(
            {"timestamp": "2026-12-12T10:01:00Z", "cpu_percent": 92.0, "ram_percent": 36.0},
            [{"pid": 999, "name": "worker", "cpu_percent": 75.0, "memory_percent": 5.0}],
            settings,
            db_path=db_path,
        )
        types = {a["metric_type"] for a in anomalies}
        assert "cpu" in types
        assert "process_cpu_spike" in types

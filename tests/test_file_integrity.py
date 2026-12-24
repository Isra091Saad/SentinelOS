"""Tests for SHA-256 File Integrity Monitoring (FIM)."""

import os
import tempfile

from backend.database.init_db import initialize_database
from backend.database.models import add_fim_directory, list_fim_events
from backend.services.alert_manager import AlertManager
from backend.services.file_integrity import FileIntegrityMonitor


def test_fim_baseline_detects_modify_create_delete():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "test.db")
        monitored_dir = os.path.join(tmp, "watched")
        os.makedirs(monitored_dir, exist_ok=True)
        target_file = os.path.join(monitored_dir, "config.conf")
        with open(target_file, "w", encoding="utf-8") as f:
            f.write("allow_root=no\n")

        initialize_database(db_path=db_path)
        dir_rec = add_fim_directory(monitored_dir, recursive=False, db_path=db_path)

        alerts = AlertManager(db_path=db_path)
        fim = FileIntegrityMonitor(alert_manager=alerts, db_path=db_path)

        # Initial baseline scan
        res1 = fim.scan_directory_baseline(dir_rec, verify_only=False)
        assert res1["scanned"] == 1
        assert res1["events"] == 0

        # Modify existing file & add a new file
        with open(target_file, "w", encoding="utf-8") as f:
            f.write("allow_root=yes\n")
        extra_file = os.path.join(monitored_dir, "backdoor.sh")
        with open(extra_file, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n")

        res2 = fim.scan_directory_baseline(dir_rec, verify_only=True)
        assert res2["events"] == 2

        events = list_fim_events(db_path=db_path)
        ev_types = {e["event_type"] for e in events}
        assert "hash_mismatch" in ev_types
        assert "created" in ev_types

        # Delete file and verify deletion detection
        os.remove(extra_file)
        res3 = fim.scan_directory_baseline(dir_rec, verify_only=True)
        assert res3["events"] >= 1
        events_after = list_fim_events(db_path=db_path)
        assert any(e["event_type"] == "deleted" for e in events_after)


def test_fim_blocks_root_directory():
    ok, _ = FileIntegrityMonitor.is_safe_directory("/")
    assert not ok

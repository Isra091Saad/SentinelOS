"""Tests for explainable suspicious process detection and risk scoring."""

from backend.config import Config
from backend.services.process_detector import evaluate_process_rules


def test_temp_dir_and_parent_child_detection():
    settings = Config.DEFAULT_SETTINGS
    proc = {
        "pid": 4321,
        "ppid": 1001,
        "name": "bash",
        "exe_path": "/tmp/evil_stage/bash",
        "cmdline": "/tmp/evil_stage/bash -c whoami",
        "username": "www-data",
        "cpu_percent": 5.0,
        "memory_percent": 1.0,
        "connections": [{"remote_addr": "198.51.100.10", "remote_port": 4444, "status": "ESTABLISHED"}],
        "deleted_binary": False,
        "permission_restricted": False,
    }
    score, level, reasons = evaluate_process_rules(proc, parent_name="nginx", settings=settings)
    assert score >= 80
    assert level == "Critical Risk"
    rule_ids = {r["rule"] for r in reasons}
    assert "temp_dir_execution" in rule_ids
    assert "suspicious_parent_child" in rule_ids
    assert "suspicious_network" in rule_ids


def test_benign_allowlisted_process_no_false_positive():
    settings = Config.DEFAULT_SETTINGS
    proc = {
        "pid": 1200,
        "ppid": 1,
        "name": "python3",
        "exe_path": "/usr/bin/python3",
        "cmdline": "/usr/bin/python3 app.py",
        "username": "ubuntu",
        "cpu_percent": 4.0,
        "memory_percent": 2.0,
        "connections": [],
        "deleted_binary": False,
        "permission_restricted": False,
    }
    score, level, reasons = evaluate_process_rules(proc, parent_name="systemd", settings=settings)
    assert score == 0
    assert level == "Low Risk"
    assert reasons == []

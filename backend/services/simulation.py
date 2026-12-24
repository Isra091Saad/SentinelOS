"""Safe, controlled threat simulation helpers for demonstrating SentinelOS detection."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

from backend.config import BASE_DIR
from backend.database.models import list_fim_directories


class SafeSimulator:
    """Runs non-destructive, controlled security test scenarios."""

    def __init__(self, alert_manager: Any = None) -> None:
        self.alert_manager = alert_manager
        self._lock = threading.Lock()
        self._active_procs: list[subprocess.Popen] = []

    def simulate_temp_process(self, duration_sec: int = 18) -> dict[str, Any]:
        """
        Launch a completely harmless Python process executing a script placed in the OS temp folder.
        This safely triggers the 'Execution from temporary directory' rule for demonstration.
        """
        duration = max(5, min(duration_sec, 45))
        temp_dir = Path(tempfile.gettempdir()) / "sentinelos_safe_sim"
        temp_dir.mkdir(parents=True, exist_ok=True)
        script_path = temp_dir / "benign_sim_worker.py"
        script_path.write_text(
            "import time, sys\n"
            "end = time.time() + float(sys.argv[1])\n"
            "x = 0\n"
            "while time.time() < end:\n"
            "    x = (x + 1) % 1000000\n"
            "    time.sleep(0.05)\n",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(script_path), str(duration)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with self._lock:
            self._active_procs.append(proc)

        if self.alert_manager:
            self.alert_manager.emit_alert(
                title="Safe Simulation Started: Temp-Directory Process",
                description=(
                    f"Controlled simulation started harmless worker PID {proc.pid} from '{script_path}' "
                    f"for {duration}s."
                ),
                severity="Informational",
                source="Simulation",
                related_entity=f"PID {proc.pid} ({script_path})",
                recommended_steps="Observe Process Monitor and Threat Detection for explainable temp-directory scoring.",
                dedupe_key=f"sim:proc:{proc.pid}",
                cooldown_seconds=5,
            )

        return {
            "scenario": "temp_process",
            "pid": proc.pid,
            "script_path": str(script_path),
            "duration_sec": duration,
            "message": f"Harmless test worker spawned (PID {proc.pid}) for {duration}s.",
        }

    def simulate_fim_activity(self, db_path: str | None = None) -> dict[str, Any]:
        """
        Safely create, modify, and clean up a test file inside a non-system monitored directory
        (prefers SentinelOS sandbox directory; never touches /etc or OS system files).
        """
        dirs = list_fim_directories(db_path=db_path)
        target_dir = None
        for d in dirs:
            p = d["path"]
            # Never write to OS system directories during simulation
            norm = p.replace("\\", "/").lower()
            if norm.startswith(("/etc", "/usr", "/bin", "/sbin", "/var/www", "c:/windows")):
                continue
            if os.path.isdir(p) and os.access(p, os.W_OK):
                target_dir = p
                break

        if not target_dir:
            target_dir = str((BASE_DIR / "data" / "monitored_sandbox").resolve())
            os.makedirs(target_dir, exist_ok=True)

        test_file = os.path.join(target_dir, "sentinelos_fim_test.txt")

        def _run_sequence() -> None:
            with open(test_file, "w", encoding="utf-8") as f:
                f.write("SentinelOS safe FIM integrity test - phase 1\n")
            time.sleep(1.5)
            with open(test_file, "a", encoding="utf-8") as f:
                f.write("SentinelOS safe FIM integrity test - modified payload\n")
            time.sleep(1.5)
            if os.path.exists(test_file):
                os.remove(test_file)

        threading.Thread(target=_run_sequence, daemon=True).start()
        return {
            "scenario": "fim_activity",
            "target_directory": target_dir,
            "test_file": test_file,
            "message": (
                f"Safe FIM sequence initiated on '{test_file}' "
                "(create -> modify -> remove over ~3 seconds)."
            ),
        }

    def simulate_cpu_burst(self, duration_sec: int = 8) -> dict[str, Any]:
        """Run a brief, bounded CPU calculation in a child worker to test anomaly detection."""
        duration = max(3, min(duration_sec, 15))
        code = (
            "import time\n"
            f"end = time.time() + {duration}\n"
            "val = 1\n"
            "while time.time() < end:\n"
            "    val = (val * 17 + 31) % 1000003\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {
            "scenario": "cpu_burst",
            "pid": proc.pid,
            "duration_sec": duration,
            "message": f"Bounded CPU burst test worker spawned (PID {proc.pid}) for {duration}s.",
        }

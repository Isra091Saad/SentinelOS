"""Suspicious process detection, explainable rule evaluation, and risk scoring."""

from datetime import datetime, timezone
import os
import platform
import stat
from typing import Any

import psutil

SHELL_AND_INTERPRETER_NAMES = {
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "curl",
    "wget",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "powershell.exe",
    "cmd.exe",
}

WEB_OR_SERVICE_PARENTS = {
    "nginx",
    "apache2",
    "httpd",
    "php-fpm",
    "caddy",
    "gunicorn",
    "uvicorn",
    "tomcat",
    "mysqld",
    "postgres",
}

STANDARD_LINUX_BIN_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/lib/",
    "/snap/",
    "/opt/",
)

UNUSUAL_REMOTE_PORTS = {4444, 5555, 6666, 6667, 1337, 31337, 9001, 9050, 8081}


def classify_risk(score: int, thresholds: dict[str, int]) -> str:
    """Classify numeric risk score into four standard SOC risk levels."""
    if score >= thresholds.get("critical", 80):
        return "Critical Risk"
    if score >= thresholds.get("high", 55):
        return "High Risk"
    if score >= thresholds.get("medium", 30):
        return "Medium Risk"
    return "Low Risk"


def _read_linux_proc_pid_info(pid: int) -> dict[str, Any]:
    """Read Linux /proc/<pid>/status and /proc/<pid>/exe metadata safely."""
    extra: dict[str, Any] = {}
    if platform.system() != "Linux":
        return extra
    try:
        exe_target = os.readlink(f"/proc/{pid}/exe")
        extra["proc_exe"] = exe_target
        extra["deleted_binary"] = exe_target.endswith(" (deleted)")
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("Uid:"):
                    parts = line.split()[1:]
                    if len(parts) >= 2:
                        extra["ruid"] = int(parts[0])
                        extra["euid"] = int(parts[1])
                elif line.startswith("Gid:"):
                    parts = line.split()[1:]
                    if len(parts) >= 2:
                        extra["rgid"] = int(parts[0])
                        extra["egid"] = int(parts[1])
    except OSError:
        pass
    return extra


def evaluate_process_rules(
    proc_info: dict[str, Any],
    parent_name: str,
    settings: dict[str, Any],
) -> tuple[int, str, list[dict[str, Any]]]:
    """
    Evaluate transparent, explainable threat rules against a single process snapshot.
    Returns (risk_score, risk_level, explanations).
    """
    rules_enabled = settings.get("process_rules", {})
    thresholds = settings.get("risk_thresholds", {"medium": 30, "high": 55, "critical": 80})
    allowlist = {p.lower() for p in settings.get("allowlisted_processes", [])}
    temp_dirs = [d.lower() for d in settings.get("suspicious_temp_dirs", [])]
    cpu_thresh = float(settings.get("process_cpu_threshold", 60.0))
    ram_thresh = float(settings.get("process_ram_threshold", 40.0))

    name = (proc_info.get("name") or "").lower()
    exe_path = (proc_info.get("exe_path") or "").strip()
    exe_lower = exe_path.lower()
    cmdline = (proc_info.get("cmdline") or "").lower()
    username = (proc_info.get("username") or "").lower()
    cpu_pct = float(proc_info.get("cpu_percent", 0.0))
    ram_pct = float(proc_info.get("memory_percent", 0.0))
    conns = proc_info.get("connections", [])
    parent_lower = (parent_name or "").lower()

    is_allowlisted = name in allowlist
    score = 0
    reasons: list[dict[str, Any]] = []

    # Rule 1: Execution from temporary directories (/tmp, /var/tmp, /dev/shm, etc.)
    if rules_enabled.get("temp_dir_execution", True):
        matched_temp = next((td for td in temp_dirs if td and (td in exe_lower or td in cmdline)), None)
        if matched_temp:
            pts = 35
            score += pts
            reasons.append(
                {
                    "rule": "temp_dir_execution",
                    "points": pts,
                    "title": "Execution from temporary directory",
                    "explanation": (
                        f"Process binary or script argument references temporary path '{matched_temp}', "
                        "which is commonly abused for staging unverified payloads."
                    ),
                }
            )

    # Rule 2: Execution from world-writable / suspicious writable locations
    if rules_enabled.get("writable_dir_execution", True) and exe_path and os.path.exists(exe_path):
        try:
            st_mode = os.stat(exe_path).st_mode
            is_world_writable = bool(st_mode & stat.S_IWOTH)
            in_suspicious_writable = any(
                seg in exe_lower for seg in ("/dev/shm", "/var/www", "/var/tmp", "public\\")
            )
            if is_world_writable or in_suspicious_writable:
                pts = 25
                score += pts
                reasons.append(
                    {
                        "rule": "writable_dir_execution",
                        "points": pts,
                        "title": "Executable in writable location",
                        "explanation": (
                            f"Executable '{exe_path}' resides in a writable or world-writable location "
                            "that could allow unauthorized tampering."
                        ),
                    }
                )
        except OSError:
            pass

    # Rule 3: Unusual parent-child relationship (e.g., web server spawning shell/network tool)
    if rules_enabled.get("suspicious_parent_child", True):
        if parent_lower in WEB_OR_SERVICE_PARENTS and name in SHELL_AND_INTERPRETER_NAMES:
            pts = 35
            score += pts
            reasons.append(
                {
                    "rule": "suspicious_parent_child",
                    "points": pts,
                    "title": "Anomalous parent-child process chain",
                    "explanation": (
                        f"Service process '{parent_name}' spawned interactive/scripting utility '{proc_info.get('name')}'. "
                        "This pattern is consistent with command-injection or web-shell activity."
                    ),
                }
            )

    # Rule 4: High CPU or RAM consumption
    if rules_enabled.get("high_cpu_memory", True):
        if cpu_pct >= cpu_thresh or ram_pct >= ram_thresh:
            pts = 20 if not is_allowlisted else 10
            score += pts
            reasons.append(
                {
                    "rule": "high_cpu_memory",
                    "points": pts,
                    "title": "Elevated process resource consumption",
                    "explanation": (
                        f"Process consuming {cpu_pct:.1f}% CPU and {ram_pct:.1f}% RAM "
                        f"(thresholds: CPU {cpu_thresh:.0f}%, RAM {ram_thresh:.0f}%)."
                    ),
                }
            )

    # Rule 5: Suspicious network connections
    if rules_enabled.get("suspicious_network", True) and conns:
        flagged_ports = [
            c for c in conns if c.get("remote_port") in UNUSUAL_REMOTE_PORTS
        ]
        external_established = [
            c
            for c in conns
            if c.get("status") == "ESTABLISHED"
            and c.get("remote_addr")
            and not c["remote_addr"].startswith(("127.", "::1", "10.", "192.168."))
        ]
        if flagged_ports:
            pts = 30
            score += pts
            ports_str = ", ".join(str(c["remote_port"]) for c in flagged_ports[:3])
            reasons.append(
                {
                    "rule": "suspicious_network",
                    "points": pts,
                    "title": "Connection to commonly abused remote port",
                    "explanation": (
                        f"Process holds socket connection to high-risk port(s): {ports_str}."
                    ),
                }
            )
        elif len(external_established) >= 15 and not is_allowlisted:
            pts = 20
            score += pts
            reasons.append(
                {
                    "rule": "suspicious_network",
                    "points": pts,
                    "title": "High external connection fan-out",
                    "explanation": (
                        f"Non-allowlisted process maintains {len(external_established)} concurrent external connections."
                    ),
                }
            )

    # Rule 6: Missing or deleted executable path on disk
    if rules_enabled.get("missing_executable", True):
        deleted_bin = bool(proc_info.get("deleted_binary"))
        pid = int(proc_info.get("pid", 0))
        if deleted_bin:
            pts = 35
            score += pts
            reasons.append(
                {
                    "rule": "missing_executable",
                    "points": pts,
                    "title": "Running binary deleted from disk",
                    "explanation": (
                        "Linux /proc/<pid>/exe indicates the backing executable was deleted while running, "
                        "which can occur after an unverified upgrade or fileless staging."
                    ),
                }
            )
        elif pid > 100 and not exe_path and not is_allowlisted and not proc_info.get("permission_restricted"):
            pts = 15
            score += pts
            reasons.append(
                {
                    "rule": "missing_executable",
                    "points": pts,
                    "title": "Unresolved executable path",
                    "explanation": (
                        "Executable path could not be resolved for user-space process. Verify manually "
                        "(may reflect kernel/protected process or missing binary)."
                    ),
                }
            )

    # Rule 7: Unexpected privilege or UID/EUID mismatch
    if rules_enabled.get("privilege_mismatch", True):
        ruid = proc_info.get("ruid")
        euid = proc_info.get("euid")
        if ruid is not None and euid is not None and ruid != euid and euid == 0:
            pts = 30
            score += pts
            reasons.append(
                {
                    "rule": "privilege_mismatch",
                    "points": pts,
                    "title": "Effective root privilege elevation (RUID != EUID)",
                    "explanation": (
                        f"Process real UID ({ruid}) differs from effective UID ({euid}=root), "
                        "indicating setuid or privilege transition."
                    ),
                }
            )
        elif (
            platform.system() == "Linux"
            and username == "root"
            and exe_path
            and not exe_path.startswith(STANDARD_LINUX_BIN_PREFIXES)
            and not is_allowlisted
        ):
            pts = 25
            score += pts
            reasons.append(
                {
                    "rule": "privilege_mismatch",
                    "points": pts,
                    "title": "Root process running outside standard system paths",
                    "explanation": (
                        f"Root-owned process '{exe_path}' is executing outside standard OS directories."
                    ),
                }
            )

    # False-positive damping for allowlisted processes if only low-confidence heuristics triggered
    if is_allowlisted and 0 < score < 35:
        score = max(0, score - 15)
        reasons.append(
            {
                "rule": "allowlist_damping",
                "points": -15,
                "title": "Allowlist baseline adjustment",
                "explanation": (
                    f"Process '{proc_info.get('name')}' matches administrator allowlist; "
                    "risk score adjusted to minimize false positives."
                ),
            }
        )

    score = min(100, max(0, score))
    risk_level = classify_risk(score, thresholds)
    return score, risk_level, reasons


class ProcessMonitorEngine:
    """Monitors active processes, evaluates risk rules, and supports safe admin termination."""

    def __init__(self) -> None:
        self._logical_cpus = psutil.cpu_count(logical=True) or 1
        # Prime per-process cpu counters
        for p in psutil.process_iter(["pid"]):
            try:
                p.cpu_percent(interval=None)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

    def collect_processes(self, settings: dict[str, Any]) -> list[dict[str, Any]]:
        """Enumerate live OS processes and evaluate threat detection rules."""
        pid_to_name: dict[int, str] = {}
        raw_records: list[dict[str, Any]] = []

        # Map socket connections by PID where OS permissions permit
        conns_by_pid: dict[int, list[dict[str, Any]]] = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.pid is None:
                    continue
                conns_by_pid.setdefault(c.pid, []).append(
                    {
                        "local_addr": c.laddr.ip if c.laddr else "",
                        "local_port": c.laddr.port if c.laddr else 0,
                        "remote_addr": c.raddr.ip if c.raddr else "",
                        "remote_port": c.raddr.port if c.raddr else 0,
                        "status": c.status,
                    }
                )
        except (psutil.AccessDenied, PermissionError, OSError):
            pass

        attrs = [
            "pid",
            "ppid",
            "name",
            "exe",
            "username",
            "cpu_percent",
            "memory_percent",
            "create_time",
            "status",
            "num_threads",
            "cmdline",
        ]
        for proc in psutil.process_iter(attrs=attrs):
            try:
                info = proc.info
                pid = int(info["pid"])
                name = info.get("name") or f"pid-{pid}"
                pid_to_name[pid] = name

                permission_restricted = False
                exe_path = info.get("exe") or ""
                if not exe_path and pid > 4:
                    # Probe whether AccessDenied prevents reading exe
                    try:
                        exe_path = proc.exe() or ""
                    except psutil.AccessDenied:
                        permission_restricted = True
                    except (psutil.NoSuchProcess, psutil.ZombieProcess):
                        continue

                cmdline_list = info.get("cmdline") or []
                cmdline = " ".join(str(x) for x in cmdline_list)[:400]
                cpu_raw = float(info.get("cpu_percent") or 0.0)
                cpu_norm = round(min(100.0, cpu_raw / max(1, self._logical_cpus)), 2)
                mem_pct = round(float(info.get("memory_percent") or 0.0), 2)
                create_ts = info.get("create_time") or 0
                start_time = (
                    datetime.fromtimestamp(create_ts, tz=timezone.utc).isoformat()
                    if create_ts > 0
                    else ""
                )

                linux_extra = _read_linux_proc_pid_info(pid)
                if not exe_path and linux_extra.get("proc_exe"):
                    exe_path = linux_extra["proc_exe"]

                raw_records.append(
                    {
                        "pid": pid,
                        "ppid": int(info.get("ppid") or 0),
                        "name": name,
                        "exe_path": exe_path,
                        "username": info.get("username") or "restricted",
                        "cpu_percent": cpu_norm,
                        "memory_percent": mem_pct,
                        "start_time": start_time,
                        "status": info.get("status") or "unknown",
                        "threads": int(info.get("num_threads") or 1),
                        "cmdline": cmdline,
                        "connections": conns_by_pid.get(pid, []),
                        "connections_count": len(conns_by_pid.get(pid, [])),
                        "permission_restricted": permission_restricted,
                        "deleted_binary": linux_extra.get("deleted_binary", False),
                        "ruid": linux_extra.get("ruid"),
                        "euid": linux_extra.get("euid"),
                    }
                )
            except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
                continue

        evaluated: list[dict[str, Any]] = []
        for rec in raw_records:
            parent_name = pid_to_name.get(rec["ppid"], "unknown")
            score, level, reasons = evaluate_process_rules(rec, parent_name, settings)
            rec["parent_name"] = parent_name
            rec["risk_score"] = score
            rec["risk_level"] = level
            rec["reasons"] = reasons
            # Trim large internal fields from response while keeping network summary
            rec.pop("ruid", None)
            rec.pop("euid", None)
            evaluated.append(rec)

        evaluated.sort(key=lambda r: (r["risk_score"], r["cpu_percent"]), reverse=True)
        return evaluated

    @staticmethod
    def terminate_process(pid: int) -> tuple[bool, str]:
        """Safely terminate a non-critical process when explicitly requested by an admin."""
        if pid <= 1 or pid == os.getpid():
            return False, "Refusing to terminate system init process or SentinelOS itself."
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                proc.kill()
            return True, f"Process '{name}' (PID {pid}) terminated successfully."
        except psutil.NoSuchProcess:
            return False, f"Process PID {pid} no longer exists."
        except psutil.AccessDenied:
            return False, f"Permission denied terminating PID {pid}. Elevated privileges required."
        except Exception as exc:
            return False, f"Failed to terminate PID {pid}: {exc}"

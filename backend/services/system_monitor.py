"""Real-time Linux and cross-platform system monitoring using psutil and /proc."""

from datetime import datetime, timezone
import os
import platform
import socket
import subprocess
import time
from typing import Any

import psutil


class SystemMonitor:
    """Collects live CPU, RAM, disk, uptime, network rate, and Linux /proc telemetry."""

    def __init__(self) -> None:
        self._last_net = psutil.net_io_counters()
        self._last_net_ts = time.monotonic()
        self._last_disk_io = psutil.disk_io_counters()
        self._last_disk_ts = time.monotonic()
        # Prime psutil cpu_percent
        psutil.cpu_percent(interval=None, percpu=False)
        psutil.cpu_percent(interval=None, percpu=True)

    @staticmethod
    def _read_linux_proc_stats() -> dict[str, Any]:
        """Read authentic Linux /proc telemetry when running on Linux."""
        if platform.system() != "Linux":
            return {"supported": False, "platform": platform.system()}

        info: dict[str, Any] = {"supported": True, "platform": "Linux"}
        try:
            with open("/proc/loadavg", "r", encoding="utf-8") as f:
                parts = f.read().strip().split()
                if len(parts) >= 4:
                    info["load_1m"] = float(parts[0])
                    info["load_5m"] = float(parts[1])
                    info["load_15m"] = float(parts[2])
                    info["running_entities"] = parts[3]
        except OSError:
            pass

        try:
            meminfo: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    num = v.strip().split()[0]
                    if num.isdigit():
                        meminfo[k] = int(num)  # kB
            info["proc_meminfo_kb"] = {
                "MemTotal": meminfo.get("MemTotal", 0),
                "MemAvailable": meminfo.get("MemAvailable", 0),
                "Buffers": meminfo.get("Buffers", 0),
                "Cached": meminfo.get("Cached", 0),
                "SwapTotal": meminfo.get("SwapTotal", 0),
                "SwapFree": meminfo.get("SwapFree", 0),
            }
        except OSError:
            pass

        try:
            with open("/proc/stat", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("ctxt "):
                        info["context_switches"] = int(line.split()[1])
                    elif line.startswith("intr "):
                        info["interrupts"] = int(line.split()[1])
                    elif line.startswith("procs_running "):
                        info["procs_running"] = int(line.split()[1])
                    elif line.startswith("procs_blocked "):
                        info["procs_blocked"] = int(line.split()[1])
        except OSError:
            pass

        try:
            res = subprocess.run(
                ["who"], capture_output=True, text=True, timeout=2, check=False
            )
            if res.returncode == 0:
                info["who_sessions"] = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        except Exception:
            pass

        return info

    def collect_snapshot(self) -> dict[str, Any]:
        """Collect a complete live snapshot of host system metrics."""
        now_iso = datetime.now(timezone.utc).isoformat()
        now_mono = time.monotonic()

        cpu_total = round(psutil.cpu_percent(interval=None), 2)
        cpu_per_core = [round(v, 2) for v in psutil.cpu_percent(interval=None, percpu=True)]
        cpu_freq = None
        try:
            freq = psutil.cpu_freq()
            if freq:
                cpu_freq = round(freq.current, 1)
        except Exception:
            pass

        vm = psutil.virtual_memory()
        try:
            swap = psutil.swap_memory()
            swap_percent = round(swap.percent, 2)
            swap_used_mb = round(swap.used / (1024**2), 1)
            swap_total_mb = round(swap.total / (1024**2), 1)
        except Exception:
            swap_percent, swap_used_mb, swap_total_mb = 0.0, 0.0, 0.0

        # Primary root disk usage
        root_mount = "/" if platform.system() != "Windows" else os.path.splitdrive(os.getcwd())[0] + "\\"
        try:
            disk_root = psutil.disk_usage(root_mount)
            disk_percent = round(disk_root.percent, 2)
            disk_used_gb = round(disk_root.used / (1024**3), 2)
            disk_total_gb = round(disk_root.total / (1024**3), 2)
        except OSError:
            disk_percent, disk_used_gb, disk_total_gb = 0.0, 0.0, 0.0

        partitions = []
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                partitions.append(
                    {
                        "device": part.device,
                        "mountpoint": part.mountpoint,
                        "fstype": part.fstype,
                        "total_gb": round(usage.total / (1024**3), 2),
                        "used_gb": round(usage.used / (1024**3), 2),
                        "free_gb": round(usage.free / (1024**3), 2),
                        "percent": round(usage.percent, 2),
                    }
                )
            except (PermissionError, OSError):
                continue

        # Network throughput rate (KB/s)
        net_now = psutil.net_io_counters()
        dt_net = max(now_mono - self._last_net_ts, 0.2)
        send_rate_kbps = round(max(0, net_now.bytes_sent - self._last_net.bytes_sent) / 1024.0 / dt_net, 2)
        recv_rate_kbps = round(max(0, net_now.bytes_recv - self._last_net.bytes_recv) / 1024.0 / dt_net, 2)
        self._last_net = net_now
        self._last_net_ts = now_mono

        # Disk I/O rates
        disk_read_kbps = 0.0
        disk_write_kbps = 0.0
        try:
            dio_now = psutil.disk_io_counters()
            if dio_now and self._last_disk_io:
                dt_disk = max(now_mono - self._last_disk_ts, 0.2)
                disk_read_kbps = round(
                    max(0, dio_now.read_bytes - self._last_disk_io.read_bytes) / 1024.0 / dt_disk, 2
                )
                disk_write_kbps = round(
                    max(0, dio_now.write_bytes - self._last_disk_io.write_bytes) / 1024.0 / dt_disk, 2
                )
            self._last_disk_io = dio_now
            self._last_disk_ts = now_mono
        except Exception:
            pass

        boot_ts = psutil.boot_time()
        uptime_seconds = max(0, int(time.time() - boot_ts))

        try:
            load_avg = os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0)
        except OSError:
            load_avg = (0.0, 0.0, 0.0)

        proc_count = len(psutil.pids())
        users = []
        try:
            for u in psutil.users():
                users.append(
                    {
                        "name": u.name,
                        "terminal": u.terminal or "session",
                        "host": u.host or "local",
                        "started": datetime.fromtimestamp(u.started, tz=timezone.utc).isoformat(),
                    }
                )
        except Exception:
            pass

        linux_proc = self._read_linux_proc_stats()
        if linux_proc.get("supported") and "load_1m" in linux_proc:
            load_1m = linux_proc["load_1m"]
            load_5m = linux_proc.get("load_5m", 0.0)
            load_15m = linux_proc.get("load_15m", 0.0)
        else:
            load_1m, load_5m, load_15m = round(load_avg[0], 2), round(load_avg[1], 2), round(load_avg[2], 2)

        return {
            "timestamp": now_iso,
            "hostname": socket.gethostname(),
            "os": platform.system(),
            "os_release": platform.release(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "cpu_percent": cpu_total,
            "cpu_per_core": cpu_per_core,
            "cpu_count_logical": psutil.cpu_count(logical=True) or 1,
            "cpu_count_physical": psutil.cpu_count(logical=False) or 1,
            "cpu_freq_mhz": cpu_freq,
            "ram_percent": round(vm.percent, 2),
            "ram_used_mb": round(vm.used / (1024**2), 1),
            "ram_available_mb": round(vm.available / (1024**2), 1),
            "ram_total_mb": round(vm.total / (1024**2), 1),
            "swap_percent": swap_percent,
            "swap_used_mb": swap_used_mb,
            "swap_total_mb": swap_total_mb,
            "disk_percent": disk_percent,
            "disk_used_gb": disk_used_gb,
            "disk_total_gb": disk_total_gb,
            "disk_read_kbps": disk_read_kbps,
            "disk_write_kbps": disk_write_kbps,
            "partitions": partitions,
            "net_sent_kbps": send_rate_kbps,
            "net_recv_kbps": recv_rate_kbps,
            "uptime_seconds": uptime_seconds,
            "boot_time": datetime.fromtimestamp(boot_ts, tz=timezone.utc).isoformat(),
            "active_processes": proc_count,
            "load_1m": load_1m,
            "load_5m": load_5m,
            "load_15m": load_15m,
            "logged_in_users": users,
            "linux_proc": linux_proc,
        }

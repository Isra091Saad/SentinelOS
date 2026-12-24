"""Network traffic and active socket connection monitoring."""

from datetime import datetime, timezone
import socket
import time
from typing import Any

import psutil

UNUSUAL_PORTS = {4444, 5555, 6666, 6667, 1337, 31337, 9001, 9050, 23, 2323}


class NetworkMonitor:
    """Monitors interface throughput, active sockets, PID mappings, and unusual connections."""

    def __init__(self) -> None:
        self._last_io = psutil.net_io_counters()
        self._last_ts = time.monotonic()

    def collect(self) -> dict[str, Any]:
        """Collect current network I/O, per-interface counters, and active connections."""
        now_iso = datetime.now(timezone.utc).isoformat()
        now_mono = time.monotonic()
        io_now = psutil.net_io_counters()
        dt = max(now_mono - self._last_ts, 0.2)

        send_rate_kbps = round(max(0, io_now.bytes_sent - self._last_io.bytes_sent) / 1024.0 / dt, 2)
        recv_rate_kbps = round(max(0, io_now.bytes_recv - self._last_io.bytes_recv) / 1024.0 / dt, 2)
        self._last_io = io_now
        self._last_ts = now_mono

        # Per-interface stats
        interfaces = []
        per_nic = psutil.net_io_counters(pernic=True)
        nic_addrs = psutil.net_if_addrs()
        nic_stats = psutil.net_if_stats()
        for nic, counters in per_nic.items():
            addrs = [
                a.address
                for a in nic_addrs.get(nic, [])
                if a.family in (socket.AF_INET, socket.AF_INET6)
            ]
            st = nic_stats.get(nic)
            interfaces.append(
                {
                    "name": nic,
                    "is_up": bool(st.isup) if st else True,
                    "speed_mbps": st.speed if st else 0,
                    "addresses": addrs[:3],
                    "bytes_sent_mb": round(counters.bytes_sent / (1024**2), 2),
                    "bytes_recv_mb": round(counters.bytes_recv / (1024**2), 2),
                    "packets_sent": counters.packets_sent,
                    "packets_recv": counters.packets_recv,
                    "errin": counters.errin,
                    "errout": counters.errout,
                    "dropin": counters.dropin,
                    "dropout": counters.dropout,
                }
            )

        # Active connections with graceful permission handling
        connections: list[dict[str, Any]] = []
        permission_limited = False
        pid_name_cache: dict[int, str] = {}
        listening_ports = 0
        suspicious_count = 0

        try:
            raw_conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            raw_conns = []
            permission_limited = True

        for c in raw_conns:
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            l_addr = c.laddr.ip if c.laddr else ""
            l_port = int(c.laddr.port) if c.laddr else 0
            r_addr = c.raddr.ip if c.raddr else ""
            r_port = int(c.raddr.port) if c.raddr else 0
            status = c.status or ("LISTEN" if not r_addr and proto == "TCP" else "ACTIVE")
            if status == "LISTEN":
                listening_ports += 1

            pid = c.pid
            proc_name = ""
            if pid is not None:
                if pid not in pid_name_cache:
                    try:
                        pid_name_cache[pid] = psutil.Process(pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pid_name_cache[pid] = f"pid-{pid}"
                proc_name = pid_name_cache[pid]

            is_suspicious = False
            reason = ""
            if r_port in UNUSUAL_PORTS:
                is_suspicious = True
                reason = f"Remote connection to commonly abused/plaintext port {r_port}"
            elif l_port in UNUSUAL_PORTS and status == "LISTEN":
                is_suspicious = True
                reason = f"Listening on unusual port {l_port}"
            elif status == "LISTEN" and l_addr in ("0.0.0.0", "::") and l_port > 1024 and proc_name.lower() in (
                "nc",
                "ncat",
                "netcat",
                "socat",
                "python",
                "python3",
            ):
                is_suspicious = True
                reason = f"Interpreter/netcat '{proc_name}' listening on all interfaces (port {l_port})"

            if is_suspicious:
                suspicious_count += 1

            connections.append(
                {
                    "timestamp": now_iso,
                    "protocol": proto,
                    "local_addr": l_addr,
                    "local_port": l_port,
                    "remote_addr": r_addr,
                    "remote_port": r_port,
                    "status": status,
                    "pid": pid,
                    "process_name": proc_name or ("restricted" if pid is None else ""),
                    "is_suspicious": is_suspicious,
                    "reason": reason,
                }
            )

        # Put suspicious & established connections first
        connections.sort(key=lambda x: (x["is_suspicious"], x["status"] == "ESTABLISHED"), reverse=True)

        snapshot = {
            "timestamp": now_iso,
            "bytes_sent": io_now.bytes_sent,
            "bytes_recv": io_now.bytes_recv,
            "packets_sent": io_now.packets_sent,
            "packets_recv": io_now.packets_recv,
            "send_rate_kbps": send_rate_kbps,
            "recv_rate_kbps": recv_rate_kbps,
            "active_connections": len(connections),
            "listening_ports": listening_ports,
            "suspicious_connections": suspicious_count,
        }

        return {
            "snapshot": snapshot,
            "interfaces": interfaces,
            "connections": connections[:300],
            "permission_limited": permission_limited,
            "inspection_scope": (
                "Socket metadata and interface counters collected via psutil; "
                "deep packet inspection (DPI) is not performed."
            ),
        }

# SentinelOS — Intelligent System Monitoring & Threat Detection

SentinelOS is a modular, real-time Linux host security operations (SOC) and telemetry platform built with **Python + Flask + Flask-SocketIO + SQLite** on the backend and **React + TypeScript + Tailwind CSS + Recharts + Framer Motion** on the frontend.

## Core Capabilities

- **Real-Time System Telemetry (`psutil` + Linux `/proc`)**: Continuous CPU (overall & per-core), RAM, swap, disk partitions & I/O, uptime, logged-in users, `/proc/loadavg`, `/proc/meminfo`, and `/proc/stat` metrics streamed via WebSockets (`Flask-SocketIO`).
- **Suspicious Process Detection Engine**: Evaluates explainable behavioral rules (execution from `/tmp` or `/dev/shm`, world-writable executable locations, anomalous parent-child chains like web server → shell, elevated resource usage, unusual remote ports, deleted running binaries via `/proc/<pid>/exe`, and RUID/EUID mismatches) with configurable weights, risk classification (`Low Risk`, `Medium Risk`, `High Risk`, `Critical Risk`), and false-positive allowlist damping.
- **Resource Anomaly Detection**: Tracks rolling statistical baselines (mean, stddev, p95) and z-scores to flag system CPU/RAM threshold breaches and sudden per-process resource surges.
- **File Integrity Monitoring (FIM)**: Uses `Watchdog` and SHA-256 baseline hashing to detect file creation, modification, deletion, permission changes, and hash mismatches across configured directories (e.g. `/etc`, `/usr/bin`, `/usr/sbin`, `/var/www` on Linux). Never modifies monitored files and blocks recursive `/` monitoring.
- **Network Activity Monitoring**: Tracks interface Tx/Rx throughput, active TCP/UDP sockets, PID process attribution where permitted, and unusual port/listener indicators. *(Note: SentinelOS performs socket metadata inspection and does not perform deep packet inspection.)*
- **Real-Time SIEM Alerts & Triage**: Deduplicated alert generation pushed live over WebSockets with severity filtering, search, investigation drawer, and persistent Acknowledge/Resolve workflow.
- **Security Reporting & Exports**: Date-range filtered reports previewable in UI and exportable as **PDF**, **CSV**, and **JSON**.
- **Session Authentication & RBAC**: Salted password hashing (`Werkzeug`), HttpOnly session cookies, and role separation (`admin` vs `analyst`). Admin confirmation is required to terminate processes or change platform settings.

---

## Project Structure

```text
sentinelos/
├── backend/
│   ├── app.py                   # Flask + SocketIO app factory & runner
│   ├── config.py                # Configuration & defaults
│   ├── auth/security.py         # Password hashing, session auth, RBAC
│   ├── database/
│   │   ├── db.py                # SQLite schema & thread-safe connection pool
│   │   ├── models.py            # Repository queries & persistence
│   │   └── init_db.py           # DB initialization & bootstrap accounts
│   ├── services/
│   │   ├── system_monitor.py    # psutil + /proc telemetry
│   │   ├── process_detector.py  # Explainable process risk engine
│   │   ├── anomaly_detector.py  # Rolling baseline & z-score spike detection
│   │   ├── file_integrity.py    # Watchdog + SHA-256 FIM
│   │   ├── network_monitor.py   # Network I/O & active socket monitor
│   │   ├── alert_manager.py     # Alert persistence, dedupe & WebSocket push
│   │   ├── monitor_orchestrator.py
│   │   └── simulation.py        # Safe, controlled test scenarios
│   ├── reporting/report_generator.py # PDF, CSV, JSON export engine
│   └── api/                     # Modular Flask Blueprints
├── frontend/
│   └── src/
│       ├── components/          # Sidebar, TopBar, Logo, AlertDrawer, Modals
│       ├── context/             # AuthContext, SocketContext
│       ├── pages/               # Login + all 11 SOC application pages
│       ├── services/api.ts
│       └── types/index.ts
├── scripts/
│   ├── start_linux.sh
│   ├── start_dev.ps1
│   └── simulate_threats.py
├── tests/                       # Pytest unit & integration tests
├── requirements.txt
└── .env.example
```

---

## Quick Start (Ubuntu Linux)

### 1. Prerequisites
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nodejs npm
```

### 2. Configure & Launch
```bash
cp .env.example .env
# Edit .env and set a strong SENTINEL_SECRET_KEY and credentials

chmod +x scripts/start_linux.sh
./scripts/start_linux.sh
```

The script creates `.venv`, installs Python requirements, builds the React frontend into `frontend/dist`, initializes SQLite (`data/sentinelos.db`), and starts the combined server on **http://localhost:5000**.

### Development Mode (Separate Hot-Reload Frontend & Backend)
```bash
# Terminal 1 (Backend)
source .venv/bin/activate
python -m backend.database.init_db
python -m backend.app

# Terminal 2 (Frontend)
cd frontend
npm install
npm run dev
```
Open **http://localhost:5173** (Vite proxies `/api` and `/socket.io` to port `5000`).

On Windows PowerShell:
```powershell
.\scripts\start_dev.ps1
```

---

## Default Bootstrap Accounts (First Run)

Configured via `.env` (or `.env.example` defaults when first initialized):
- **Administrator**: `admin` / `SentinelAdmin!2026`
- **Analyst (Read/Triage)**: `analyst` / `SentinelAnalyst!2026`

Change these immediately in production or add new operators in **Settings → Operator Accounts**.

---

## Linux Privilege & Permission Notes

SentinelOS runs cleanly as an unprivileged user and handles `PermissionError` / `AccessDenied` gracefully. However, certain Linux kernel/system telemetry improves when run with elevated privileges or capabilities:
- Viewing `exe` paths and active sockets (`psutil.net_connections`) for processes owned by other users or `root`.
- Hashing root-only files inside `/etc` (e.g., `/etc/shadow`, `/etc/sudoers`) during File Integrity Monitoring.

If you run SentinelOS under a dedicated service account on Ubuntu, consider granting read-only capabilities where needed or running the monitoring service under `systemd` with appropriate permissions.

---

## Safe Threat Simulation & Testing

To verify detection pipelines safely without any destructive behavior:
1. Open **Threat Detection** in the UI and use the **Safe Threat Simulation Lab** buttons (`Simulate Temp Process`, `Simulate FIM Event`, `Simulate CPU Spike`), or run:
   ```bash
   python scripts/simulate_threats.py all
   ```
2. Run the automated test suite:
   ```bash
   pytest -v
   ```

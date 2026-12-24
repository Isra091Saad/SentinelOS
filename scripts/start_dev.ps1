$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $RootDir

if (-not (Test-Path ".venv")) {
    py -m venv .venv
}

.\.venv\Scripts\python.exe -m backend.database.init_db
Write-Host "[SentinelOS] Starting Backend on http://127.0.0.1:5000 ..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$RootDir'; .\.venv\Scripts\python.exe -m backend.app"

Write-Host "[SentinelOS] Starting Frontend Vite Dev Server on http://localhost:5173 ..."
Set-Location "$RootDir\frontend"
npm.cmd run dev

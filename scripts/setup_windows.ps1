$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "[IGDS] Setting up Python virtual environment in $Root\.venv ..." -ForegroundColor Cyan
if (-not (Test-Path "$Root\.venv\Scripts\python.exe")) {
    python -m venv "$Root\.venv"
}

& "$Root\.venv\Scripts\python.exe" -m pip install --upgrade pip
& "$Root\.venv\Scripts\python.exe" -m pip install -r "$Root\requirements.txt"

Write-Host "[IGDS] Setup complete. Launch with: .\run.bat" -ForegroundColor Green

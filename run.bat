@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -m app.main
) else (
    echo [IGDS] Virtual environment not found. Run scripts\setup_windows.ps1 first.
    pause
    exit /b 1
)

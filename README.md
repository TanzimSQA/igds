# Information Gathering & Discovery Suite (IGDS)

A modular, cross-Linux and Windows 11 desktop platform for **authorized, defensive asset discovery and reconnaissance**.

## Key Features
- **Cross-Linux Support**: Detects Kali Linux, Parrot Security OS, Ubuntu, Debian, Linux Mint, Fedora, Arch Linux, BlackArch, and openSUSE via `/etc/os-release` and package managers (`apt`/`dpkg`, `dnf`, `yum`, `pacman`, `zypper`, `flatpak`).
- **Windows 11 Integration**: Native dark PySide6 GUI supporting Windows Local tools, WSL2 distributions (Kali, Ubuntu, or any installed distro), and authorized remote Linux SSH profiles.
- **Official Baseline + Extended Catalog**: Includes all **49 entries** from `kali-tools-information-gathering` plus **22 maintained open-source & cross-platform tools** (71 total), with accurate license attribution (e.g., `Nmap-NPSL`, `Proprietary-Freeware` for Maltego, OSI licenses).
- **Mandatory Safety & Scope Controls**: Project-level allowlist, authorization confirmation gate for active discovery, wildcard rejection, CIDR size cap, restricted tool blocking (`masscan`, `hping3`, `fragrouter`, etc.), passive-by-default mode, timeouts, emergency stop, and sanitized JSONL audit logs.
- **Unified Result Engine**: Normalizes, validates, deduplicates, correlates, and stores findings in SQLite (WAL mode) with backup/restore.
- **Reporting**: Exports XSS-safe **HTML**, **JSON**, **CSV**, and **PDF** reports.
- **Extensible Plugin System**: Opt-in `ToolAdapter` plugins without rewriting the core app.

## Quick Start (Windows 11)
```powershell
cd "D:\tools\Information gathering & discovery"
powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1
.\run.bat
```

## Quick Start (Kali Linux & Other Linux Distributions)
```bash
git clone https://github.com/TanzimSQA/igds.git
cd igds
bash scripts/setup_linux.sh
./run.sh
```

## CLI Usage
```powershell
.\.venv\Scripts\python.exe -m app.cli env
.\.venv\Scripts\python.exe -m app.cli tools
.\.venv\Scripts\python.exe -m app.cli report --project-id 1 --format html --output reports\output\report.html
```

## Documentation
- [User Guide](docs/USER_GUIDE.md)
- [Installation](docs/INSTALLATION.md)
- [Cross-Linux & Kali Integration](docs/KALI_INTEGRATION.md)
- [Tool Catalog](docs/TOOL_CATALOG.md)
- [Plugin Development](docs/PLUGIN_DEVELOPMENT.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

## License
MIT License (see `LICENSE`). Individual external tools retain their own upstream licenses recorded in `catalog/license_registry.json`.

# IGDS Installation Guide

## Windows 11 Setup
```powershell
cd "D:\tools\Information gathering & discovery"
powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1
.\run.bat
```

## Linux Setup (Cross-Distribution)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m app.main
```

## Optional: Installing External Discovery Tools
IGDS never runs bulk or unverified `curl | bash` installs. Use your distribution's official package manager:
- **Kali / Parrot**: `sudo apt install kali-tools-information-gathering`
- **Ubuntu / Debian / Mint**: `sudo apt install nmap dnsrecon fping sslscan wafw00f whatweb`
- **Fedora**: `sudo dnf install nmap fping sslscan arp-scan traceroute`
- **Arch / BlackArch**: `sudo pacman -S nmap fping sslscan arp-scan`
- **openSUSE**: `sudo zypper install nmap fping sslscan arp-scan`
- **Go tools (Subfinder, HTTPX, DNSx, Naabu, Katana)**: `go install <module>@latest`

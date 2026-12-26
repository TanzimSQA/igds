# Troubleshooting

## WSL2 shows "not installed" on Windows 11
Install WSL2 and a distribution manually if desired:
```powershell
wsl --install -d kali-linux
```
IGDS works immediately on Windows 11 using built-in cross-platform adapters (`nslookup`, `ping`, `tracert`, `arp-table`, `openssl-tls`, `python-http-probe`, `python-dns-email`) even without WSL2.

## ProjectDiscovery `httpx` not detected
If Python's `httpx` HTTP client is installed on `PATH`, IGDS intentionally rejects it because it is a different tool. Install ProjectDiscovery `httpx` via Go or inside Kali (`httpx-toolkit`).

## Active scan blocked by Scope Validator
Open **Target Manager**, verify the target is in the allowlist, ensure CIDR prefix is `/24` or narrower (or adjust in **Settings**), and confirm the authorization checkbox.

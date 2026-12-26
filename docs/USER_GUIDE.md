# IGDS User Guide

## 1. What Is Information Gathering?
Information gathering (reconnaissance) is the defensive process of mapping authorized IT assets—domains, subdomains, IP addresses, hosts, open services, web technologies, and TLS certificates—before security hardening or auditing.

## 2. Passive vs. Active Mode
- **Passive (Default)**: Reads public or local cached data without sending active probes to the target (e.g., DNS lookups, ARP cache inspection, `subfinder`, `theHarvester`).
- **Active**: Sends packets or HTTP requests to the target (e.g., `ping`, `nmap`, `sslscan`, HTTP header probing). Requires explicit authorization confirmation inside **Target Manager**.

## 3. Creating a Project & Adding Authorized Targets
1. Open **Target Manager**.
2. Enter a project name and click **Create Project**.
3. Add explicit targets: IP (`127.0.0.1`), CIDR (`/24` minimum prefix), domain (`example.test`), hostname, or URL (`http://127.0.0.1:8080`). Wildcards (`*`) are rejected.
4. For active discovery, check the authorization confirmation box.

## 4. Running Discovery Modules
1. Open **Scan Center**.
2. Select a target, execution mode (`Passive` or `Active`), environment (`Windows Local`, `WSL2`, or configured `SSH`), and one of the 16 discovery modules.
3. Check/uncheck individual tools in the module list.
4. Click **Start Discovery**. Use **Emergency Stop** anytime to terminate running subprocesses immediately.

## 5. Viewing Results & Exporting Reports
- Inspect deduplicated findings and raw JSON evidence in **Results Viewer**.
- Export **HTML**, **JSON**, **CSV**, or **PDF** reports in **Reports**.

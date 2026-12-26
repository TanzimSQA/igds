# Tool Catalog Overview

IGDS tracks **71 catalogued tools**:
- **49 Kali Baseline Entries** from `kali-tools-information-gathering` (`catalog/kali_baseline.json`)
- **22 Extended & Cross-Platform Tools** (`catalog/opensource_tools.json`)
- **License Registry** (`catalog/license_registry.json`)

## Important Licensing Notes
- **Nmap, Ncat, Zenmap**: Licensed under the **Nmap Public Source License (Nmap-NPSL)** — source-available with commercial redistribution restrictions (not OSI-approved).
- **Maltego**: **Proprietary-Freeware** — closed-source software with Community Edition limits.
- **Restricted Tools**: `masscan`, `hping3`, `fragrouter`, `ftester`, `irpas`, `thc-ipv6`, `unicornscan`, `braa`, `firewalk`, `smtp-user-enum`, `swaks` are flagged as restricted and disabled in standard scan workflows.

## Variant Collision Protection
Python's HTTP client package installs an `httpx` binary that conflicts with ProjectDiscovery's `httpx` reconnaissance tool. IGDS checks version output signatures before marking `httpx-pd` as installed.

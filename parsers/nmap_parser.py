"""Nmap XML output parser converting hosts, IPs, ports, and services to normalized findings."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any


def parse_nmap_xml(xml_text: str, *, project: str, target: str, scan_type: str = "service_discovery") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    text = (xml_text or "").strip()
    if not text:
        return findings
    # Strip any preamble before XML declaration
    idx = text.find("<?xml")
    if idx > 0:
        text = text[idx:]
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return findings

    for host in root.findall("host"):
        status_el = host.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        if state != "up":
            continue

        ip_addr = ""
        mac_addr = ""
        for addr in host.findall("address"):
            atype = addr.attrib.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip_addr:
                ip_addr = addr.attrib.get("addr", "")
            elif atype == "mac":
                mac_addr = addr.attrib.get("addr", "")

        hostnames = [
            hn.attrib.get("name", "")
            for hn in host.findall("hostnames/hostname")
            if hn.attrib.get("name")
        ]
        host_label = ip_addr or (hostnames[0] if hostnames else target)

        if ip_addr:
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "discovered_host",
                "value": ip_addr,
                "source_tool": "nmap",
                "scan_type": scan_type,
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"state": state, "hostnames": hostnames, "mac": mac_addr},
                "tags": ["nmap", "host"],
            })
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "ip_address",
                "value": ip_addr,
                "source_tool": "nmap",
                "scan_type": scan_type,
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"hostnames": hostnames},
                "tags": ["nmap", "ip"],
            })

        for hn in hostnames:
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "domain",
                "value": hn.lower(),
                "source_tool": "nmap",
                "scan_type": scan_type,
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"ip": ip_addr},
                "tags": ["nmap", "hostname"],
            })

        for port in host.findall("ports/port"):
            pstate_el = port.find("state")
            pstate = pstate_el.attrib.get("state", "") if pstate_el is not None else ""
            if pstate != "open":
                continue
            proto = port.attrib.get("protocol", "tcp")
            portid = port.attrib.get("portid", "")
            svc = port.find("service")
            svc_name = svc.attrib.get("name", "unknown") if svc is not None else "unknown"
            product = svc.attrib.get("product", "") if svc is not None else ""
            version = svc.attrib.get("version", "") if svc is not None else ""
            val = f"{host_label}:{portid}/{proto} ({svc_name})"
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "open_service",
                "value": val,
                "source_tool": "nmap",
                "scan_type": scan_type,
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {
                    "host": host_label,
                    "port": portid,
                    "protocol": proto,
                    "state": pstate,
                    "service": svc_name,
                    "product": product,
                    "version": version,
                },
                "tags": ["nmap", "service", svc_name],
            })
    return findings

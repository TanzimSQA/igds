"""Parsers for DNS, host reachability, ARP, route, and subdomain tools."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from parsers.common import parse_json_safe, parse_jsonl_safe

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")


def parse_nslookup_output(
    text: str, *, project: str, target: str, record_type: str = "A"
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not text:
        return findings
    rt = record_type.upper()
    in_answer = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("non-authoritative answer"):
            in_answer = True
            continue
        if rt in ("A", "AAAA") and (in_answer or "address:" in low or "addresses:" in low):
            if "server:" in low:
                continue
            for m in _IP_RE.findall(line):
                try:
                    ip = ipaddress.ip_address(m)
                except ValueError:
                    continue
                if in_answer or ip.is_global or not line.lower().startswith("address:  192.168"):
                    findings.append({
                        "project": project,
                        "target": target,
                        "finding_type": "dns_record",
                        "value": f"{rt} {target} -> {ip}",
                        "source_tool": "nslookup",
                        "scan_type": "dns_enum",
                        "scope_status": "authorized",
                        "confidence": "observed",
                        "evidence": {"record_type": rt, "raw": line},
                        "tags": ["dns", rt],
                    })
                    findings.append({
                        "project": project,
                        "target": target,
                        "finding_type": "ip_address",
                        "value": str(ip),
                        "source_tool": "nslookup",
                        "scan_type": "dns_enum",
                        "scope_status": "authorized",
                        "confidence": "observed",
                        "evidence": {"hostname": target, "record_type": rt},
                        "tags": ["dns", "ip"],
                    })
        elif rt == "MX" and ("mail exchanger" in low):
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "dns_record",
                "value": f"MX {line}",
                "source_tool": "nslookup",
                "scan_type": "dns_enum",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"record_type": "MX", "raw": line},
                "tags": ["dns", "MX", "email"],
            })
        elif rt == "NS" and ("nameserver" in low):
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "dns_record",
                "value": f"NS {line}",
                "source_tool": "nslookup",
                "scan_type": "dns_enum",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"record_type": "NS", "raw": line},
                "tags": ["dns", "NS"],
            })
        elif rt == "TXT" and ('"' in line or "text =" in low):
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "dns_record",
                "value": f"TXT {line}",
                "source_tool": "nslookup",
                "scan_type": "dns_enum",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"record_type": "TXT", "raw": line},
                "tags": ["dns", "TXT"],
            })
        elif rt == "SOA" and ("primary name server" in low or "responsible mail addr" in low):
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "dns_record",
                "value": f"SOA {line}",
                "source_tool": "nslookup",
                "scan_type": "dns_enum",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"record_type": "SOA", "raw": line},
                "tags": ["dns", "SOA"],
            })
    return findings


def parse_dnsrecon_json(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    data = parse_json_safe(text)
    if not isinstance(data, list):
        return []
    findings: list[dict[str, Any]] = []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        rtype = str(rec.get("type", "UNKNOWN"))
        if rtype == "ScanInfo":
            continue
        name = str(rec.get("name", target))
        addr = str(rec.get("address", rec.get("target", rec.get("strings", ""))))
        val = f"{rtype} {name} -> {addr}" if addr else f"{rtype} {name}"
        findings.append({
            "project": project,
            "target": target,
            "finding_type": "dns_record",
            "value": val,
            "source_tool": "dnsrecon",
            "scan_type": "dns_enum",
            "scope_status": "authorized",
            "confidence": "observed",
            "evidence": rec,
            "tags": ["dnsrecon", rtype],
        })
        if rec.get("address"):
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "ip_address",
                "value": str(rec["address"]),
                "source_tool": "dnsrecon",
                "scan_type": "dns_enum",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"hostname": name, "record_type": rtype},
                "tags": ["dnsrecon", "ip"],
            })
    return findings


def parse_subfinder_jsonl(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for obj in parse_jsonl_safe(text):
        host = str(obj.get("host", "")).strip().lower()
        if not host:
            continue
        findings.append({
            "project": project,
            "target": target,
            "finding_type": "subdomain",
            "value": host,
            "source_tool": "subfinder",
            "scan_type": "subdomain",
            "scope_status": "unverified",  # Revalidate before active scanning!
            "confidence": "observed",
            "evidence": obj,
            "tags": ["subfinder", "passive", "subdomain"],
        })
    return findings


def parse_arp_table(text: str, *, project: str, target: str = "local_lan") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        ips = _IP_RE.findall(line)
        macs = _MAC_RE.findall(line)
        if not ips or not macs:
            continue
        ip_str = ips[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_multicast or ip_str.endswith(".255"):
                continue
        except ValueError:
            continue
        findings.append({
            "project": project,
            "target": target,
            "finding_type": "discovered_host",
            "value": ip_str,
            "source_tool": "arp-table",
            "scan_type": "local_network",
            "scope_status": "authorized",
            "confidence": "observed",
            "evidence": {"mac": macs[0].lower(), "raw": line.strip()},
            "tags": ["passive", "arp", "local_network"],
        })
    return findings


def parse_ping_output(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    low = (text or "").lower()
    if "ttl=" in low or "bytes from" in low or "reply from" in low:
        ips = _IP_RE.findall(text)
        host_val = ips[0] if ips else target
        return [{
            "project": project,
            "target": target,
            "finding_type": "discovered_host",
            "value": host_val,
            "source_tool": "ping",
            "scan_type": "host_discovery",
            "scope_status": "authorized",
            "confidence": "observed",
            "evidence": {"reachable": True, "sample": text.strip()[:300]},
            "tags": ["ping", "icmp", "host"],
        }]
    return []


def parse_traceroute_output(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d{1,2})\s+(.+)$", line)
        if not m:
            continue
        hop_num, rest = m.group(1), m.group(2).strip()
        if "request timed out" in rest.lower() or "* * *" in rest:
            continue
        ips = _IP_RE.findall(rest)
        if not ips:
            continue
        findings.append({
            "project": project,
            "target": target,
            "finding_type": "route_hop",
            "value": f"hop {hop_num}: {ips[-1]}",
            "source_tool": "tracert",
            "scan_type": "route_discovery",
            "scope_status": "authorized",
            "confidence": "observed",
            "evidence": {"hop": int(hop_num), "ip": ips[-1], "raw": line.strip()},
            "tags": ["route", "hop"],
        })
    return findings


def parse_fping_output(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if "is alive" in line.lower():
            host = line.split()[0]
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "discovered_host",
                "value": host,
                "source_tool": "fping",
                "scan_type": "host_discovery",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"raw": line},
                "tags": ["fping", "icmp", "host"],
            })
    return findings

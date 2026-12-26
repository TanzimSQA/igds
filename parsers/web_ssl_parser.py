"""Parsers for Web, WAF, HTTPX, WhatWeb, SSLScan, and OpenSSL TLS tools."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from parsers.common import parse_json_safe, parse_jsonl_safe


def parse_httpx_jsonl(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for obj in parse_jsonl_safe(text):
        url = str(obj.get("url", target))
        techs = obj.get("tech") or obj.get("technologies") or []
        status = obj.get("status_code") or obj.get("status-code")
        title = obj.get("title", "")
        webserver = obj.get("webserver", "")
        if webserver:
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "technology",
                "value": f"Server: {webserver}",
                "source_tool": "httpx-pd",
                "scan_type": "web",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"url": url, "status_code": status, "title": title},
                "tags": ["web", "httpx", "server"],
            })
        for t in techs:
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "technology",
                "value": str(t),
                "source_tool": "httpx-pd",
                "scan_type": "web",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"url": url, "status_code": status, "title": title},
                "tags": ["web", "httpx", "tech"],
            })
    return findings


def parse_whatweb_json(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    data = parse_json_safe(text)
    if not isinstance(data, list):
        return []
    findings: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        plugins = item.get("plugins", {})
        if not isinstance(plugins, dict):
            continue
        for pname, pdata in plugins.items():
            ver = ""
            if isinstance(pdata, dict) and pdata.get("version"):
                ver = " " + ",".join(str(x) for x in pdata["version"])
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "technology",
                "value": f"{pname}{ver}".strip(),
                "source_tool": "whatweb",
                "scan_type": "web",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"url": item.get("target", target), "plugin": pname},
                "tags": ["web", "whatweb"],
            })
    return findings


def parse_wafw00f_json(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    data = parse_json_safe(text)
    if not isinstance(data, list):
        return []
    findings: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        detected = item.get("detected", False)
        fw = item.get("firewall", "None")
        if detected:
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "waf",
                "value": str(fw),
                "source_tool": "wafw00f",
                "scan_type": "web",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": item,
                "tags": ["web", "waf"],
            })
    return findings


def parse_sslscan_xml(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    idx = text.find("<?xml")
    if idx > 0:
        text = text[idx:]
    try:
        root = ET.fromstring(text.strip())
    except ET.ParseError:
        return findings
    for proto in root.findall(".//protocol"):
        if proto.attrib.get("enabled") == "1":
            name = f"{proto.attrib.get('type', '').upper()} {proto.attrib.get('version', '')}".strip()
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "ssl_tls",
                "value": f"Enabled protocol: {name}",
                "source_tool": "sslscan",
                "scan_type": "ssl_tls",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": dict(proto.attrib),
                "tags": ["ssl_tls", "protocol"],
            })
    return findings


def parse_openssl_cert_text(text: str, *, project: str, target: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not text:
        return findings
    for label, pattern in [
        ("Subject", r"subject\s*=\s*(.+)"),
        ("Issuer", r"issuer\s*=\s*(.+)"),
        ("Not Before", r"notBefore\s*=\s*(.+)"),
        ("Not After", r"notAfter\s*=\s*(.+)"),
    ]:
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            findings.append({
                "project": project,
                "target": target,
                "finding_type": "ssl_tls",
                "value": f"{label}: {m.group(1).strip()}",
                "source_tool": "openssl-tls",
                "scan_type": "ssl_tls",
                "scope_status": "authorized",
                "confidence": "observed",
                "evidence": {"field": label, "raw": m.group(1).strip()},
                "tags": ["ssl_tls", "certificate"],
            })
    return findings

"""Verified IGDS adapters for cross-platform built-ins and standard Linux/Kali tools."""
from __future__ import annotations

import platform
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin, urlparse

from adapters.base import AdapterResult, ToolAdapter, is_windows_local
from core.process_manager import ProcessManager, ProcessResult
from core.scope_validator import NormalizedTarget, ScopeValidator, extract_host
from integrations.env_manager import EnvironmentManager
from parsers.dns_parser import (
    parse_arp_table,
    parse_dnsrecon_json,
    parse_fping_output,
    parse_nslookup_output,
    parse_ping_output,
    parse_subfinder_jsonl,
    parse_traceroute_output,
)
from parsers.nmap_parser import parse_nmap_xml
from parsers.web_ssl_parser import (
    parse_httpx_jsonl,
    parse_openssl_cert_text,
    parse_sslscan_xml,
    parse_wafw00f_json,
    parse_whatweb_json,
)


class NslookupAdapter(ToolAdapter):
    tool_id = "nslookup"
    name = "nslookup (System DNS)"
    executable = "nslookup"
    category = "dns_discovery"
    supported_modes = ["passive", "dns_enum"]
    version_args = ["-version"]

    def validate_input(self, target: NormalizedTarget) -> tuple[bool, str]:
        if target.target_type == "cidr":
            return False, "nslookup accepts a domain, hostname, URL, or IP (not a CIDR range)."
        return True, ""

    def build_command(self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local") -> list[str]:
        host = extract_host(target)
        return ["nslookup", "-type=A", host]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_nslookup_output(result.stdout, project=project, target=target, record_type="A")

    def execute(self, *, target: NormalizedTarget, project: str, scan_type: str, mode: str,
                env_mgr: EnvironmentManager, env_id: str, pm: ProcessManager, timeout: int = 60,
                run_id: str = "", cancel_event: threading.Event | None = None,
                scope_validator: ScopeValidator | None = None) -> AdapterResult:
        ok, msg = self.validate_input(target)
        if not ok:
            return AdapterResult(self.tool_id, target.value, scan_type, mode, env_id, "skipped", error=msg)
        host = extract_host(target)
        start = time.monotonic()
        all_findings: list[dict[str, Any]] = []
        raw_out_parts: list[str] = []
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA"):
            if cancel_event and cancel_event.is_set():
                return AdapterResult(self.tool_id, target.value, scan_type, mode, env_id, "cancelled",
                                     duration_seconds=round(time.monotonic() - start, 3), error="Cancelled.")
            cmd = env_mgr.wrap_command(env_id, ["nslookup", f"-type={rtype}", host])
            res = pm.run(cmd, run_id=run_id, timeout=min(15, timeout), environment=env_id, cancel_event=cancel_event)
            raw_out_parts.append(f"--- {rtype} ---\n{res.stdout}")
            all_findings.extend(parse_nslookup_output(res.stdout, project=project, target=host, record_type=rtype))
        return AdapterResult(
            tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode, environment=env_id,
            status="completed", exit_code=0, duration_seconds=round(time.monotonic() - start, 3),
            findings=all_findings, raw_stdout="\n".join(raw_out_parts)[:8000],
        )


class PingAdapter(ToolAdapter):
    tool_id = "ping"
    name = "ping (System ICMP)"
    executable = "ping"
    category = "host_discovery"
    supported_modes = ["active", "host_discovery"]

    def validate_input(self, target: NormalizedTarget) -> tuple[bool, str]:
        if target.target_type == "cidr":
            return False, "System ping requires a single host or IP (not a CIDR range)."
        return True, ""

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        host = extract_host(target)
        if is_windows_local(env_kind):
            return ["ping", "-n", "2", "-w", "1500", host]
        return ["ping", "-c", "2", "-W", "2", host]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_ping_output(result.stdout, project=project, target=target)


class TracerouteAdapter(ToolAdapter):
    tool_id = "tracert"
    name = "traceroute / tracert"
    executable = "tracert" if platform.system().lower() == "windows" else "traceroute"
    category = "network_discovery"
    supported_modes = ["active", "route_discovery"]

    def validate_input(self, target: NormalizedTarget) -> tuple[bool, str]:
        if target.target_type == "cidr":
            return False, "Route discovery requires a single host or IP."
        return True, ""

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        host = extract_host(target)
        if is_windows_local(env_kind):
            return ["tracert", "-d", "-h", "15", "-w", "1000", host]
        return ["traceroute", "-n", "-m", "15", "-w", "2", host]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_traceroute_output(result.stdout, project=project, target=target)


class ArpTableAdapter(ToolAdapter):
    tool_id = "arp-table"
    name = "ARP Neighbor Table"
    executable = "arp"
    category = "host_discovery"
    supported_modes = ["passive", "local_network"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local") -> list[str]:
        if is_windows_local(env_kind):
            return ["arp", "-a"]
        return ["arp", "-an"]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_arp_table(result.stdout, project=project, target=target)


class OpenSSLTLSAdapter(ToolAdapter):
    tool_id = "openssl-tls"
    name = "OpenSSL TLS Inspector"
    executable = "openssl"
    category = "ssl_tls"
    supported_modes = ["active", "ssl_tls"]
    version_args = ["version"]

    def validate_input(self, target: NormalizedTarget) -> tuple[bool, str]:
        if target.target_type == "cidr":
            return False, "OpenSSL TLS inspector requires a single host/domain/URL."
        return True, ""

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        host = extract_host(target)
        port = 443
        if target.target_type == "url":
            p = urlparse(target.value)
            if p.port:
                port = p.port
        return ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_openssl_cert_text(result.stdout, project=project, target=target)

    def execute(self, *, target: NormalizedTarget, project: str, scan_type: str, mode: str,
                env_mgr: EnvironmentManager, env_id: str, pm: ProcessManager, timeout: int = 30,
                run_id: str = "", cancel_event: threading.Event | None = None,
                scope_validator: ScopeValidator | None = None) -> AdapterResult:
        """Use Python stdlib ssl module for clean, non-hanging TLS cert inspection."""
        ok, msg = self.validate_input(target)
        if not ok:
            return AdapterResult(self.tool_id, target.value, scan_type, mode, env_id, "skipped", error=msg)
        host = extract_host(target)
        port = 443
        if target.target_type == "url":
            p = urlparse(target.value)
            if p.port:
                port = p.port
        start = time.monotonic()
        findings: list[dict[str, Any]] = []
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=min(10, timeout)) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    proto = ssock.version() or "unknown"
                    cipher = ssock.cipher()
                    cert = ssock.getpeercert() or {}
            findings.append({
                "project": project, "target": target.value, "finding_type": "ssl_tls",
                "value": f"TLS Protocol: {proto}", "source_tool": self.tool_id,
                "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                "evidence": {"protocol": proto, "cipher": cipher[0] if cipher else "", "port": port},
                "tags": ["ssl_tls", "protocol"],
            })
            if cert.get("notAfter"):
                findings.append({
                    "project": project, "target": target.value, "finding_type": "ssl_tls",
                    "value": f"Certificate Expires: {cert['notAfter']}", "source_tool": self.tool_id,
                    "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"notBefore": cert.get("notBefore", ""), "notAfter": cert["notAfter"],
                                 "subject": str(cert.get("subject", "")), "issuer": str(cert.get("issuer", ""))},
                    "tags": ["ssl_tls", "certificate"],
                })
            sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
            if sans:
                findings.append({
                    "project": project, "target": target.value, "finding_type": "ssl_tls",
                    "value": f"SAN count: {len(sans)}", "source_tool": self.tool_id,
                    "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"sans": sans[:50]},
                    "tags": ["ssl_tls", "san"],
                })
            return AdapterResult(
                tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
                environment=env_id, status="completed", exit_code=0,
                duration_seconds=round(time.monotonic() - start, 3), findings=findings,
            )
        except Exception as exc:
            return AdapterResult(
                tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
                environment=env_id, status="failed", exit_code=1,
                duration_seconds=round(time.monotonic() - start, 3), error=str(exc),
            )


class PythonHttpProbeAdapter(ToolAdapter):
    """Built-in read-only HTTP header, title, and security header fingerprinter."""
    tool_id = "python-http-probe"
    name = "IGDS HTTP Header & Tech Probe"
    executable = "python"
    category = "web_recon"
    supported_modes = ["active", "web"]

    def is_installed(self, env_mgr: EnvironmentManager, env_id: str) -> tuple[bool, str]:
        return True, "built-in"

    def detect_version(self, env_mgr: EnvironmentManager, env_id: str) -> str:
        return f"IGDS built-in Python {platform.python_version()}"

    def validate_input(self, target: NormalizedTarget) -> tuple[bool, str]:
        if target.target_type == "cidr":
            return False, "HTTP probe requires a URL, domain, hostname, or IP."
        return True, ""

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        return ["python", "-builtin-http-probe", target.value]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return []

    def execute(self, *, target: NormalizedTarget, project: str, scan_type: str, mode: str,
                env_mgr: EnvironmentManager, env_id: str, pm: ProcessManager, timeout: int = 20,
                run_id: str = "", cancel_event: threading.Event | None = None,
                scope_validator: ScopeValidator | None = None) -> AdapterResult:
        ok, msg = self.validate_input(target)
        if not ok:
            return AdapterResult(self.tool_id, target.value, scan_type, mode, env_id, "skipped", error=msg)
        start = time.monotonic()
        url = target.value if target.target_type == "url" else f"http://{target.value}"

        class _SafeRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg_txt, headers, newurl):
                abs_url = urljoin(req.full_url, newurl)
                if scope_validator and not scope_validator.is_redirect_allowed(abs_url):
                    raise urllib.error.HTTPError(abs_url, code, "Redirect outside authorized scope blocked.", headers, fp)
                return super().redirect_request(req, fp, code, msg_txt, headers, abs_url)

        opener = urllib.request.build_opener(_SafeRedirect)
        req = urllib.request.Request(url, headers={"User-Agent": "IGDS-AssetDiscovery/1.0"}, method="GET")
        findings: list[dict[str, Any]] = []
        try:
            with opener.open(req, timeout=min(10, timeout)) as resp:
                status_code = resp.getcode()
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(65536).decode("utf-8", errors="replace")
            title_m = re.search(r"<title[^>]*>(.*?)</title>", body, flags=re.IGNORECASE | re.DOTALL)
            title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120] if title_m else ""
            if headers.get("server"):
                findings.append({
                    "project": project, "target": target.value, "finding_type": "technology",
                    "value": f"Server: {headers['server']}", "source_tool": self.tool_id,
                    "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"url": url, "status": status_code, "title": title},
                    "tags": ["web", "header", "server"],
                })
            if headers.get("x-powered-by"):
                findings.append({
                    "project": project, "target": target.value, "finding_type": "technology",
                    "value": f"X-Powered-By: {headers['x-powered-by']}", "source_tool": self.tool_id,
                    "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"url": url, "status": status_code},
                    "tags": ["web", "header", "framework"],
                })
            sec_headers = [
                h for h in ("strict-transport-security", "content-security-policy", "x-frame-options",
                            "x-content-type-options", "referrer-policy")
                if h not in headers
            ]
            findings.append({
                "project": project, "target": target.value, "finding_type": "technology",
                "value": f"HTTP {status_code} ({title or 'no title'})", "source_tool": self.tool_id,
                "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                "evidence": {"url": url, "status": status_code, "title": title, "missing_security_headers": sec_headers},
                "tags": ["web", "http"],
            })
            return AdapterResult(
                tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
                environment=env_id, status="completed", exit_code=0,
                duration_seconds=round(time.monotonic() - start, 3), findings=findings,
            )
        except Exception as exc:
            return AdapterResult(
                tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
                environment=env_id, status="failed", exit_code=1,
                duration_seconds=round(time.monotonic() - start, 3), error=str(exc),
            )


class PythonEmailConfigAdapter(ToolAdapter):
    """Analyzes MX, SPF, and DMARC DNS configuration without sending email."""
    tool_id = "python-dns-email"
    name = "IGDS Email Domain Analyzer (SPF/DMARC/MX)"
    executable = "nslookup"
    category = "dns_discovery"
    supported_modes = ["passive", "email_config"]

    def validate_input(self, target: NormalizedTarget) -> tuple[bool, str]:
        if target.target_type not in ("domain", "url"):
            return False, "Email domain analyzer requires a domain name."
        return True, ""

    def build_command(self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local") -> list[str]:
        return ["nslookup", "-type=TXT", extract_host(target)]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return []

    def execute(self, *, target: NormalizedTarget, project: str, scan_type: str, mode: str,
                env_mgr: EnvironmentManager, env_id: str, pm: ProcessManager, timeout: int = 30,
                run_id: str = "", cancel_event: threading.Event | None = None,
                scope_validator: ScopeValidator | None = None) -> AdapterResult:
        ok, msg = self.validate_input(target)
        if not ok:
            return AdapterResult(self.tool_id, target.value, scan_type, mode, env_id, "skipped", error=msg)
        domain = extract_host(target)
        start = time.monotonic()
        findings: list[dict[str, Any]] = []
        for qtype, qname in (("MX", domain), ("TXT", domain), ("TXT", f"_dmarc.{domain}")):
            res = pm.run(env_mgr.wrap_command(env_id, ["nslookup", f"-type={qtype}", qname]),
                         run_id=run_id, timeout=15, environment=env_id, cancel_event=cancel_event)
            out = res.stdout
            if qtype == "MX":
                for line in out.splitlines():
                    if "mail exchanger" in line.lower():
                        findings.append({
                            "project": project, "target": domain, "finding_type": "email_config",
                            "value": f"MX: {line.strip()}", "source_tool": self.tool_id,
                            "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                            "evidence": {"record": line.strip()}, "tags": ["email", "mx"],
                        })
            elif qname.startswith("_dmarc.") and "v=dmarc1" in out.lower():
                findings.append({
                    "project": project, "target": domain, "finding_type": "email_config",
                    "value": "DMARC record present", "source_tool": self.tool_id,
                    "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"raw": out.strip()[:500]}, "tags": ["email", "dmarc"],
                })
            elif not qname.startswith("_dmarc.") and "v=spf1" in out.lower():
                findings.append({
                    "project": project, "target": domain, "finding_type": "email_config",
                    "value": "SPF record present", "source_tool": self.tool_id,
                    "scan_type": scan_type, "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"raw": out.strip()[:500]}, "tags": ["email", "spf"],
                })
        return AdapterResult(
            tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
            environment=env_id, status="completed", exit_code=0,
            duration_seconds=round(time.monotonic() - start, 3), findings=findings,
        )


# ---------- Standard Kali / Cross-Linux External Tool Adapters ----------

class NmapAdapter(ToolAdapter):
    tool_id = "nmap"
    name = "Nmap"
    executable = "nmap"
    category = "network_discovery"
    supported_modes = ["active", "host_discovery", "service_discovery"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        host = extract_host(target)
        if mode == "host_discovery":
            return ["nmap", "-sn", "-T3", "-oX", "-", host]
        return ["nmap", "-sT", "-sV", "--top-ports", "100", "-T3", "--version-light", "-oX", "-", host]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_nmap_xml(result.stdout, project=project, target=target, scan_type=scan_type)


class FpingAdapter(ToolAdapter):
    tool_id = "fping"
    name = "fping"
    executable = "fping"
    category = "host_discovery"
    supported_modes = ["active", "host_discovery", "local_network"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        if target.target_type == "cidr":
            return ["fping", "-a", "-g", "-r", "1", "-t", "300", "-i", "20", target.value]
        return ["fping", "-a", "-r", "1", "-t", "500", extract_host(target)]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_fping_output(result.stdout, project=project, target=target)


class DNSReconAdapter(ToolAdapter):
    tool_id = "dnsrecon"
    name = "DNSRecon"
    executable = "dnsrecon"
    category = "dns_discovery"
    supported_modes = ["passive", "active", "dns_enum"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local") -> list[str]:
        return ["dnsrecon", "-d", extract_host(target), "-t", "std", "-j", "/dev/stdout"]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_dnsrecon_json(result.stdout, project=project, target=target)


class DnsenumAdapter(ToolAdapter):
    tool_id = "dnsenum"
    name = "dnsenum"
    executable = "dnsenum"
    category = "dns_discovery"
    supported_modes = ["passive", "active", "dns_enum"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local") -> list[str]:
        return ["dnsenum", "--noreverse", "--nocolor", extract_host(target)]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if re.search(r"\bIN\s+(A|AAAA|MX|NS|TXT|SOA|CNAME)\b", line):
                findings.append({
                    "project": project, "target": target, "finding_type": "dns_record",
                    "value": line[:180], "source_tool": self.tool_id, "scan_type": scan_type,
                    "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"raw": line}, "tags": ["dnsenum", "dns"],
                })
        return findings


class SubfinderAdapter(ToolAdapter):
    tool_id = "subfinder"
    name = "Subfinder"
    executable = "subfinder"
    category = "dns_discovery"
    supported_modes = ["passive", "subdomain"]
    version_args = ["-version"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local") -> list[str]:
        return ["subfinder", "-d", extract_host(target), "-silent", "-json"]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_subfinder_jsonl(result.stdout, project=project, target=target)


class HttpxPDAdapter(ToolAdapter):
    tool_id = "httpx-pd"
    name = "ProjectDiscovery httpx"
    executable = "httpx"
    category = "web_recon"
    supported_modes = ["active", "web"]
    version_args = ["-version"]
    version_signature = "projectdiscovery"

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        return ["httpx", "-u", target.value, "-silent", "-json", "-title", "-tech-detect", "-status-code", "-web-server"]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_httpx_jsonl(result.stdout, project=project, target=target)


class WhatWebAdapter(ToolAdapter):
    tool_id = "whatweb"
    name = "WhatWeb"
    executable = "whatweb"
    category = "web_recon"
    supported_modes = ["active", "web"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        url = target.value if target.target_type == "url" else f"http://{target.value}"
        return ["whatweb", "--log-json=-", "--color=never", "-a", "1", url]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_whatweb_json(result.stdout, project=project, target=target)


class Wafw00fAdapter(ToolAdapter):
    tool_id = "wafw00f"
    name = "WAFW00F"
    executable = "wafw00f"
    category = "web_recon"
    supported_modes = ["active", "web"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        url = target.value if target.target_type == "url" else f"http://{target.value}"
        return ["wafw00f", "-f", "json", "-o", "-", url]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_wafw00f_json(result.stdout, project=project, target=target)


class SslscanAdapter(ToolAdapter):
    tool_id = "sslscan"
    name = "sslscan"
    executable = "sslscan"
    category = "ssl_tls"
    supported_modes = ["active", "ssl_tls"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        return ["sslscan", "--no-colour", "--xml=-", extract_host(target)]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        return parse_sslscan_xml(result.stdout, project=project, target=target)


class TheHarvesterAdapter(ToolAdapter):
    tool_id = "theharvester"
    name = "theHarvester"
    executable = "theHarvester"
    category = "osint"
    supported_modes = ["passive", "osint", "domain_recon", "subdomain"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local") -> list[str]:
        return ["theHarvester", "-d", extract_host(target), "-b", "crtsh,duckduckgo", "-l", "50"]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        host = extract_host(target)
        for line in result.stdout.splitlines():
            s = line.strip().lower()
            if s.endswith("." + host) and " " not in s:
                findings.append({
                    "project": project, "target": target, "finding_type": "subdomain",
                    "value": s, "source_tool": self.tool_id, "scan_type": scan_type,
                    "scope_status": "unverified", "confidence": "observed",
                    "evidence": {"raw": line.strip()}, "tags": ["theharvester", "osint", "subdomain"],
                })
        return findings


class Enum4linuxAdapter(ToolAdapter):
    tool_id = "enum4linux"
    name = "enum4linux"
    executable = "enum4linux"
    category = "smb_discovery"
    supported_modes = ["active", "smb"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        return ["enum4linux", "-S", extract_host(target)]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line in result.stdout.splitlines():
            if "Disk" in line or "IPC" in line or "Sharename" in line:
                findings.append({
                    "project": project, "target": target, "finding_type": "smb_share",
                    "value": line.strip()[:160], "source_tool": self.tool_id, "scan_type": scan_type,
                    "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"raw": line.strip()}, "tags": ["smb", "enum4linux"],
                })
        return findings


class SnmpcheckAdapter(ToolAdapter):
    tool_id = "snmpcheck"
    name = "snmpcheck"
    executable = "snmp-check"
    category = "snmp_discovery"
    supported_modes = ["active", "snmp"]

    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        return ["snmp-check", extract_host(target)]

    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line in result.stdout.splitlines():
            if any(k in line.lower() for k in ("hostname", "description", "contact", "location")):
                findings.append({
                    "project": project, "target": target, "finding_type": "snmp_info",
                    "value": line.strip()[:180], "source_tool": self.tool_id, "scan_type": scan_type,
                    "scope_status": "authorized", "confidence": "observed",
                    "evidence": {"raw": line.strip()}, "tags": ["snmp", "snmpcheck"],
                })
        return findings


def get_builtin_adapters() -> list[ToolAdapter]:
    return [
        NslookupAdapter(),
        PingAdapter(),
        TracerouteAdapter(),
        ArpTableAdapter(),
        OpenSSLTLSAdapter(),
        PythonHttpProbeAdapter(),
        PythonEmailConfigAdapter(),
        NmapAdapter(),
        FpingAdapter(),
        DNSReconAdapter(),
        DnsenumAdapter(),
        SubfinderAdapter(),
        HttpxPDAdapter(),
        WhatWebAdapter(),
        Wafw00fAdapter(),
        SslscanAdapter(),
        TheHarvesterAdapter(),
        Enum4linuxAdapter(),
        SnmpcheckAdapter(),
    ]

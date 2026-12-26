"""Mandatory target normalization and scope enforcement engine."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlparse

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))*\.?$"
)
_SHELL_META_RE = re.compile(r"[;&|`$<>\\!\n\r\t]")


@dataclass(frozen=True)
class NormalizedTarget:
    """Validated, normalized target entry."""
    raw: str
    value: str
    target_type: str  # ip | cidr | domain | hostname | url
    is_private: bool = False


@dataclass
class ScopeCheckResult:
    """Outcome of validating a candidate target against an allowlist."""
    allowed: bool
    reason: str
    normalized: NormalizedTarget | None = None
    resolved_ips: list[str] = field(default_factory=list)


def normalize_target(raw: str) -> NormalizedTarget:
    """Parse and validate an IP, CIDR, URL, domain, or hostname safely."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("Target cannot be empty.")
    if _SHELL_META_RE.search(text):
        raise ValueError(f"Target contains disallowed characters: {text!r}")

    # URL
    if "://" in text:
        parsed = urlparse(text)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Unsupported or invalid URL: {text!r}")
        host = parsed.hostname.lower().rstrip(".")
        is_priv = _is_private_or_loopback_host(host)
        clean_url = f"{parsed.scheme}://{host}"
        if parsed.port:
            clean_url += f":{parsed.port}"
        if parsed.path and parsed.path != "/":
            clean_url += parsed.path
        return NormalizedTarget(raw=raw, value=clean_url, target_type="url", is_private=is_priv)

    # CIDR
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        return NormalizedTarget(
            raw=raw,
            value=str(net),
            target_type="cidr",
            is_private=net.is_private or net.is_loopback,
        )

    # IP address
    try:
        ip = ipaddress.ip_address(text)
        return NormalizedTarget(
            raw=raw,
            value=str(ip),
            target_type="ip",
            is_private=ip.is_private or ip.is_loopback,
        )
    except ValueError:
        pass

    # Wildcard rejected to prevent uncontrolled expansion
    if "*" in text:
        raise ValueError("Wildcard targets are not permitted in IGDS scope rules.")

    # Domain or hostname
    host = text.lower().rstrip(".")
    if not _HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid hostname or domain: {text!r}")
    t_type = "domain" if "." in host else "hostname"
    return NormalizedTarget(
        raw=raw,
        value=host,
        target_type=t_type,
        is_private=(host == "localhost" or host.endswith(".local") or host.endswith(".test")),
    )


def _is_private_or_loopback_host(host: str) -> bool:
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return host.endswith(".local") or host.endswith(".test")


def extract_host(target: NormalizedTarget) -> str:
    if target.target_type == "url":
        return (urlparse(target.value).hostname or "").lower()
    return target.value


class ScopeValidator:
    """Enforces project-level target allowlists and authorization confirmation."""

    def __init__(
        self,
        allowlist: Iterable[str],
        *,
        authorization_confirmed: bool = False,
        max_ipv4_prefix: int = 24,
        allow_subdomains: bool = False,
    ) -> None:
        self.authorization_confirmed = authorization_confirmed
        self.max_ipv4_prefix = max_ipv4_prefix
        self.allow_subdomains = allow_subdomains
        self.entries: list[NormalizedTarget] = []
        self._ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._domains: set[str] = set()

        for raw in allowlist:
            norm = normalize_target(raw)
            self.entries.append(norm)
            if norm.target_type == "ip":
                self._ips.add(ipaddress.ip_address(norm.value))
            elif norm.target_type == "cidr":
                self._networks.append(ipaddress.ip_network(norm.value, strict=False))
            else:
                self._domains.add(extract_host(norm))

    def validate(
        self,
        candidate: str,
        *,
        mode: str = "active",
        resolve_dns: bool = False,
    ) -> ScopeCheckResult:
        try:
            norm = normalize_target(candidate)
        except ValueError as exc:
            return ScopeCheckResult(allowed=False, reason=str(exc))

        if mode == "active" and not self.authorization_confirmed:
            return ScopeCheckResult(
                allowed=False,
                reason="Authorization confirmation is required before running active discovery.",
                normalized=norm,
            )

        if not self.entries:
            return ScopeCheckResult(
                allowed=False,
                reason="Project allowlist is empty. Add an authorized target first.",
                normalized=norm,
            )

        # Reject overly broad CIDRs (prevent internet-wide scanning)
        if norm.target_type == "cidr":
            net = ipaddress.ip_network(norm.value, strict=False)
            if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < self.max_ipv4_prefix:
                return ScopeCheckResult(
                    allowed=False,
                    reason=(
                        f"CIDR {norm.value} exceeds allowed scan size (minimum prefix /{self.max_ipv4_prefix})."
                    ),
                    normalized=norm,
                )
            if isinstance(net, ipaddress.IPv6Network) and net.prefixlen < 120:
                return ScopeCheckResult(
                    allowed=False,
                    reason="IPv6 CIDR exceeds allowed scan size (minimum prefix /120).",
                    normalized=norm,
                )

        if not self._matches_allowlist(norm):
            return ScopeCheckResult(
                allowed=False,
                reason=f"Target '{norm.value}' is outside the authorized project scope.",
                normalized=norm,
            )

        resolved: list[str] = []
        if resolve_dns and norm.target_type in ("domain", "hostname", "url"):
            host = extract_host(norm)
            try:
                infos = socket.getaddrinfo(host, None)
                resolved = sorted({info[4][0] for info in infos})
            except socket.gaierror:
                resolved = []
            # If user explicitly restricted scope to IPs/CIDRs as well, verify resolved IPs
            if resolved and (self._ips or self._networks) and host not in self._domains:
                for ip_str in resolved:
                    if not self._ip_allowed(ipaddress.ip_address(ip_str)):
                        return ScopeCheckResult(
                            allowed=False,
                            reason=f"Resolved IP {ip_str} for '{host}' is outside authorized IP scope.",
                            normalized=norm,
                            resolved_ips=resolved,
                        )

        return ScopeCheckResult(
            allowed=True,
            reason="Target matches authorized project scope.",
            normalized=norm,
            resolved_ips=resolved,
        )

    def _matches_allowlist(self, norm: NormalizedTarget) -> bool:
        if norm.target_type == "ip":
            return self._ip_allowed(ipaddress.ip_address(norm.value))
        if norm.target_type == "cidr":
            net = ipaddress.ip_network(norm.value, strict=False)
            return any(
                net.version == allowed.version and net.subnet_of(allowed)  # type: ignore[arg-type]
                for allowed in self._networks
            )
        host = extract_host(norm)
        # Check if host is actually a literal IP inside a URL
        try:
            ip = ipaddress.ip_address(host)
            return self._ip_allowed(ip)
        except ValueError:
            pass
        if host in self._domains:
            return True
        if self.allow_subdomains:
            return any(host.endswith("." + d) for d in self._domains)
        return False

    def _ip_allowed(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if ip in self._ips:
            return True
        return any(ip in net for net in self._networks)

    def is_redirect_allowed(self, redirect_url: str) -> bool:
        return self.validate(redirect_url, mode="active", resolve_dns=False).allowed

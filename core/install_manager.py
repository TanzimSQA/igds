"""Cross-distribution tool installation guidance manager (no auto bulk installs)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from integrations.linux_compat import LinuxEnvInfo, format_install_command

INSTALL_PROFILES: dict[str, list[str]] = {
    "essential": ["nmap", "dnsrecon", "fping", "sslscan", "wafw00f"],
    "network": ["nmap", "fping", "arp-scan", "netdiscover", "naabu", "rustscan", "nbtscan"],
    "dns": ["dnsrecon", "dnsenum", "fierce", "subfinder", "dnsx", "dnstwist", "amass"],
    "osint": ["theharvester", "recon-ng", "spiderfoot", "metagoofil", "dmitry"],
    "web": ["httpx-pd", "whatweb", "wafw00f", "katana", "testssl", "sslscan"],
    "kali_baseline": [],  # Filled dynamically from source_group == kali_baseline
}


@dataclass
class InstallPlan:
    tool_id: str
    name: str
    distro: str
    package_manager: str
    package_name: str
    command: str
    available_in_distro: bool
    estimated_size_mb: int
    license: str
    upstream_url: str
    alternatives: list[str]
    notes: str


class InstallManager:
    """Computes official, distro-aware installation commands and profiles."""

    @staticmethod
    def plan_for_tool(tool: dict[str, Any], linux_info: LinuxEnvInfo | None = None) -> InstallPlan:
        pkgs: dict[str, str] = tool.get("package_names", {}) or {}
        distro_name = linux_info.distro_name if (linux_info and linux_info.is_linux) else "Windows / Cross-Platform"
        pm_key = linux_info.pkg_key() if (linux_info and linux_info.is_linux) else ""

        chosen_pm = ""
        chosen_pkg = ""
        alternatives: list[str] = []

        if pm_key and pm_key in pkgs:
            chosen_pm = pm_key
            chosen_pkg = pkgs[pm_key]
        elif linux_info and linux_info.is_linux and linux_info.primary_package_manager in pkgs:
            chosen_pm = linux_info.primary_package_manager
            chosen_pkg = pkgs[chosen_pm]
        else:
            # Show official alternative methods (Go, pip, or other distro repos)
            for alt_key in ("go", "pip", "flatpak", "apt_debian", "apt_ubuntu", "dnf", "pacman", "zypper", "apt_kali"):
                if alt_key in pkgs:
                    cmd = format_install_command(alt_key, pkgs[alt_key])
                    if cmd:
                        alternatives.append(f"{alt_key}: {cmd}")
            if not chosen_pm and ("go" in pkgs or "pip" in pkgs):
                chosen_pm = "go" if "go" in pkgs else "pip"
                chosen_pkg = pkgs[chosen_pm]

        command = format_install_command(chosen_pm, chosen_pkg) if (chosen_pm and chosen_pkg) else ""
        return InstallPlan(
            tool_id=tool.get("id", ""),
            name=tool.get("name", ""),
            distro=distro_name,
            package_manager=chosen_pm or "manual",
            package_name=chosen_pkg,
            command=command,
            available_in_distro=bool(pm_key and pm_key in pkgs),
            estimated_size_mb=int(tool.get("estimated_size_mb", 0)),
            license=str(tool.get("license", "Unknown")),
            upstream_url=str(tool.get("upstream_url", "")),
            alternatives=alternatives,
            notes=str(tool.get("notes", "")),
        )

    @staticmethod
    def profile_summary(
        profile_name: str, catalog: list[dict[str, Any]], linux_info: LinuxEnvInfo | None = None
    ) -> dict[str, Any]:
        if profile_name == "kali_baseline":
            tools = [t for t in catalog if t.get("source_group") == "kali_baseline" and not t.get("restricted")]
        else:
            ids = set(INSTALL_PROFILES.get(profile_name, []))
            tools = [t for t in catalog if t.get("id") in ids]
        plans = [InstallManager.plan_for_tool(t, linux_info) for t in tools]
        total_mb = sum(p.estimated_size_mb for p in plans)
        return {
            "profile": profile_name,
            "count": len(plans),
            "estimated_size_mb": total_mb,
            "plans": plans,
        }

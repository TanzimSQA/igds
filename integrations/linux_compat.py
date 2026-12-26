"""Cross-Linux distribution and package manager detection engine."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SUPPORTED_DISTROS = {
    "kali": "Kali Linux",
    "parrot": "Parrot Security OS",
    "ubuntu": "Ubuntu",
    "debian": "Debian",
    "linuxmint": "Linux Mint",
    "fedora": "Fedora",
    "arch": "Arch Linux",
    "blackarch": "BlackArch Linux",
    "opensuse": "openSUSE",
    "opensuse-leap": "openSUSE Leap",
    "opensuse-tumbleweed": "openSUSE Tumbleweed",
}


@dataclass
class LinuxEnvInfo:
    """Detected Linux distribution and system capability metadata."""
    is_linux: bool = False
    distro_id: str = "unknown"
    distro_name: str = "Unknown"
    distro_version: str = ""
    id_like: list[str] = field(default_factory=list)
    kernel_version: str = ""
    architecture: str = ""
    package_managers: list[str] = field(default_factory=list)
    primary_package_manager: str = ""
    is_root: bool = False
    capabilities: list[str] = field(default_factory=list)
    is_wsl: bool = False

    def pkg_key(self) -> str:
        """Map detected distro to catalog package_names key."""
        if self.distro_id in ("kali", "parrot"):
            return "apt_kali"
        if self.distro_id in ("debian",):
            return "apt_debian"
        if self.distro_id in ("ubuntu", "linuxmint", "pop") or "ubuntu" in self.id_like:
            return "apt_ubuntu"
        if "debian" in self.id_like:
            return "apt_debian"
        if self.distro_id == "blackarch":
            return "pacman_blackarch"
        if self.distro_id == "arch" or "arch" in self.id_like:
            return "pacman"
        if self.distro_id in ("fedora", "rhel", "centos", "rocky", "almalinux") or "fedora" in self.id_like:
            return "dnf"
        if "opensuse" in self.distro_id or "suse" in self.id_like:
            return "zypper"
        return self.primary_package_manager


def parse_os_release(content: str) -> dict[str, str]:
    """Parse key=value pairs from /etc/os-release content."""
    data: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip().strip('"').strip("'")
    return data


def detect_package_managers_from_map(found: dict[str, bool]) -> tuple[list[str], str]:
    ordered = ["apt", "dpkg", "dnf", "yum", "pacman", "zypper", "flatpak"]
    available = [pm for pm in ordered if found.get(pm, False)]
    primary = ""
    for candidate in ("apt", "dnf", "pacman", "zypper", "yum", "flatpak", "dpkg"):
        if candidate in available:
            primary = candidate
            break
    return available, primary


def detect_local_linux() -> LinuxEnvInfo:
    """Detect native Linux distro, package managers, and capabilities."""
    if platform.system().lower() != "linux":
        return LinuxEnvInfo(
            is_linux=False,
            distro_id="windows" if platform.system().lower() == "windows" else platform.system().lower(),
            distro_name=f"{platform.system()} {platform.release()}",
            distro_version=platform.version(),
            kernel_version=platform.release(),
            architecture=platform.machine(),
        )

    os_rel: dict[str, str] = {}
    os_release_path = Path("/etc/os-release")
    if os_release_path.exists():
        os_rel = parse_os_release(os_release_path.read_text(encoding="utf-8", errors="replace"))

    distro_id = os_rel.get("ID", "unknown").lower()
    # BlackArch overlay check on Arch Linux
    if distro_id == "arch" and Path("/etc/pacman.d/blackarch-mirrorlist").exists():
        distro_id = "blackarch"

    distro_name = os_rel.get("PRETTY_NAME") or SUPPORTED_DISTROS.get(distro_id, os_rel.get("NAME", "Linux"))
    distro_version = os_rel.get("VERSION_ID", os_rel.get("VERSION", ""))
    id_like = [x.lower() for x in os_rel.get("ID_LIKE", "").split() if x.strip()]

    pm_map = {pm: shutil.which(pm) is not None for pm in ("apt", "dpkg", "dnf", "yum", "pacman", "zypper", "flatpak")}
    pms, primary_pm = detect_package_managers_from_map(pm_map)

    is_wsl = False
    proc_ver = Path("/proc/version")
    if proc_ver.exists():
        pv = proc_ver.read_text(encoding="utf-8", errors="replace").lower()
        is_wsl = "microsoft" in pv or "wsl" in pv

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    caps: list[str] = []
    if shutil.which("capsh"):
        try:
            res = subprocess.run(["capsh", "--print"], capture_output=True, text=True, timeout=3, shell=False)
            for line in res.stdout.splitlines():
                if line.startswith("Current:"):
                    caps = [c.strip() for c in line.split(":", 1)[1].split(",") if c.strip()]
                    break
        except Exception:
            pass

    return LinuxEnvInfo(
        is_linux=True,
        distro_id=distro_id,
        distro_name=distro_name,
        distro_version=distro_version,
        id_like=id_like,
        kernel_version=platform.release(),
        architecture=platform.machine(),
        package_managers=pms,
        primary_package_manager=primary_pm,
        is_root=is_root,
        capabilities=caps,
        is_wsl=is_wsl,
    )


def format_install_command(package_manager: str, package_name: str) -> str:
    """Return official, safe package manager install command."""
    if not package_name:
        return ""
    pm = package_manager.lower()
    if pm in ("apt", "apt_kali", "apt_debian", "apt_ubuntu"):
        return f"sudo apt update && sudo apt install -y {package_name}"
    if pm == "dnf":
        return f"sudo dnf install -y {package_name}"
    if pm == "yum":
        return f"sudo yum install -y {package_name}"
    if pm in ("pacman", "pacman_blackarch"):
        return f"sudo pacman -S --needed {package_name}"
    if pm == "zypper":
        return f"sudo zypper install -y {package_name}"
    if pm == "flatpak":
        return f"flatpak install -y {package_name}"
    if pm == "go":
        return f"go install {package_name}"
    if pm == "pip":
        return f"python3 -m pip install --user {package_name}"
    return ""

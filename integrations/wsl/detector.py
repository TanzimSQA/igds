"""WSL2 distribution detector supporting Kali, Ubuntu, Debian, and other distros."""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field


@dataclass
class WSLDistro:
    name: str
    state: str
    version: str
    is_default: bool = False
    is_kali: bool = False
    is_ubuntu: bool = False


@dataclass
class WSLStatus:
    available: bool = False
    installed: bool = False
    error: str = ""
    distros: list[WSLDistro] = field(default_factory=list)

    @property
    def kali_distro(self) -> WSLDistro | None:
        for d in self.distros:
            if d.is_kali:
                return d
        return None

    @property
    def ubuntu_distro(self) -> WSLDistro | None:
        for d in self.distros:
            if d.is_ubuntu:
                return d
        return None


def parse_wsl_list_output(raw: str) -> list[WSLDistro]:
    """Parse output of `wsl -l -v` safely (handles UTF-16/NUL artifacts)."""
    cleaned = raw.replace("\x00", "")
    distros: list[WSLDistro] = []
    for line in cleaned.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("name") or "windows subsystem for linux" in line.lower():
            continue
        is_default = line.startswith("*")
        if is_default:
            line = line[1:].strip()
        parts = re.split(r"\s{2,}|\t+", line)
        if len(parts) < 3:
            tokens = line.split()
            if len(tokens) >= 3:
                parts = [tokens[0], tokens[1], tokens[2]]
            else:
                continue
        name, state, version = parts[0].strip(), parts[1].strip(), parts[2].strip()
        low = name.lower()
        distros.append(
            WSLDistro(
                name=name,
                state=state,
                version=version,
                is_default=is_default,
                is_kali=("kali" in low),
                is_ubuntu=("ubuntu" in low),
            )
        )
    return distros


def detect_wsl() -> WSLStatus:
    """Detect WSL2 availability and all installed Linux distributions on Windows."""
    if platform.system().lower() != "windows":
        return WSLStatus(available=False, installed=False, error="Not running on Windows.")
    wsl_bin = shutil.which("wsl.exe") or shutil.which("wsl")
    if not wsl_bin:
        return WSLStatus(available=False, installed=False, error="wsl.exe not found.")
    try:
        proc = subprocess.run(
            [wsl_bin, "-l", "-v"],
            capture_output=True,
            timeout=5,
            shell=False,
        )
    except Exception as exc:
        return WSLStatus(available=True, installed=False, error=str(exc))

    raw_out = (proc.stdout or b"").decode("utf-16-le", errors="ignore")
    if not raw_out.strip():
        raw_out = (proc.stdout or b"").decode("utf-8", errors="ignore")
    raw_err = (proc.stderr or b"").decode("utf-16-le", errors="ignore")
    if not raw_err.strip():
        raw_err = (proc.stderr or b"").decode("utf-8", errors="ignore")
    combined = (raw_out + "\n" + raw_err).replace("\x00", "").strip()

    if proc.returncode != 0 or "is not installed" in combined.lower() or "has no installed distributions" in combined.lower():
        return WSLStatus(available=True, installed=False, error=combined[:300])

    distros = parse_wsl_list_output(raw_out)
    return WSLStatus(available=True, installed=bool(distros), distros=distros)

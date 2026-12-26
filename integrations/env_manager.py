"""Unified execution environment manager (Windows Local, Native Linux, WSL2, Authorized SSH)."""
from __future__ import annotations

import platform
import shlex
import shutil
from dataclasses import dataclass, field
from typing import Any

from app.config import SSHProfile
from integrations.linux_compat import LinuxEnvInfo, detect_local_linux
from integrations.wsl.detector import WSLStatus, detect_wsl


@dataclass
class ExecutionEnvironment:
    env_id: str  # local | native_linux | wsl:<name> | ssh:<name>
    label: str
    kind: str  # windows_local | native_linux | wsl | ssh
    available: bool
    distro: str = ""
    details: dict[str, Any] = field(default_factory=dict)


class EnvironmentManager:
    """Detects available Windows/Linux/WSL2/SSH environments and wraps commands safely."""

    def __init__(self, ssh_profile: SSHProfile | None = None) -> None:
        self.ssh_profile = ssh_profile or SSHProfile()
        self.local_linux: LinuxEnvInfo = detect_local_linux()
        self.wsl_status: WSLStatus = detect_wsl() if platform.system().lower() == "windows" else WSLStatus()
        self.environments: list[ExecutionEnvironment] = self._discover()

    def _discover(self) -> list[ExecutionEnvironment]:
        envs: list[ExecutionEnvironment] = []
        system = platform.system().lower()
        if system == "linux":
            envs.append(
                ExecutionEnvironment(
                    env_id="native_linux",
                    label=f"Native {self.local_linux.distro_name}",
                    kind="native_linux",
                    available=True,
                    distro=self.local_linux.distro_id,
                    details={
                        "kernel": self.local_linux.kernel_version,
                        "arch": self.local_linux.architecture,
                        "package_managers": self.local_linux.package_managers,
                        "primary_pm": self.local_linux.primary_package_manager,
                        "is_root": self.local_linux.is_root,
                    },
                )
            )
        else:
            envs.append(
                ExecutionEnvironment(
                    env_id="local",
                    label=f"Windows Local ({platform.release()})",
                    kind="windows_local",
                    available=True,
                    distro="windows",
                    details={"arch": platform.machine()},
                )
            )
            if self.wsl_status.installed:
                for d in self.wsl_status.distros:
                    tag = "Kali" if d.is_kali else ("Ubuntu" if d.is_ubuntu else d.name)
                    envs.append(
                        ExecutionEnvironment(
                            env_id=f"wsl:{d.name}",
                            label=f"WSL2: {d.name} ({tag})",
                            kind="wsl",
                            available=True,
                            distro="kali" if d.is_kali else ("ubuntu" if d.is_ubuntu else d.name.lower()),
                            details={"state": d.state, "version": d.version, "default": d.is_default},
                        )
                    )

        if self.ssh_profile.enabled and self.ssh_profile.host and self.ssh_profile.username:
            has_ssh = shutil.which("ssh") is not None
            envs.append(
                ExecutionEnvironment(
                    env_id=f"ssh:{self.ssh_profile.name or self.ssh_profile.host}",
                    label=f"SSH: {self.ssh_profile.username}@{self.ssh_profile.host}:{self.ssh_profile.port}",
                    kind="ssh",
                    available=has_ssh,
                    distro="remote_linux",
                    details={"host": self.ssh_profile.host, "port": self.ssh_profile.port},
                )
            )
        return envs

    def refresh(self, ssh_profile: SSHProfile | None = None) -> list[ExecutionEnvironment]:
        if ssh_profile is not None:
            self.ssh_profile = ssh_profile
        self.local_linux = detect_local_linux()
        self.wsl_status = detect_wsl() if platform.system().lower() == "windows" else WSLStatus()
        self.environments = self._discover()
        return self.environments

    def get_env(self, env_id: str) -> ExecutionEnvironment:
        for e in self.environments:
            if e.env_id == env_id:
                return e
        if self.environments:
            return self.environments[0]
        return ExecutionEnvironment(env_id="local", label="Local", kind="windows_local", available=True)

    def preferred_env(self, preferred: str = "auto", preferred_wsl: str = "") -> ExecutionEnvironment:
        if preferred == "wsl":
            for e in self.environments:
                if e.kind == "wsl" and (not preferred_wsl or e.env_id == f"wsl:{preferred_wsl}"):
                    return e
        if preferred not in ("auto", "wsl"):
            for e in self.environments:
                if e.env_id == preferred or e.kind == preferred:
                    return e
        # Auto preference: native Linux -> WSL Kali -> WSL any -> local
        for e in self.environments:
            if e.kind == "native_linux":
                return e
        for e in self.environments:
            if e.kind == "wsl" and e.distro == "kali":
                return e
        return self.environments[0]

    def wrap_command(self, env_id: str, args: list[str]) -> list[str]:
        """Wrap an argument array to run inside local, WSL2, or SSH safely."""
        env = self.get_env(env_id)
        if env.kind in ("windows_local", "native_linux"):
            return list(args)
        if env.kind == "wsl":
            distro_name = env.env_id.split(":", 1)[1]
            return ["wsl.exe", "-d", distro_name, "--exec", *args]
        if env.kind == "ssh":
            cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p", str(self.ssh_profile.port)]
            if self.ssh_profile.key_path:
                cmd.extend(["-i", self.ssh_profile.key_path])
            cmd.append(f"{self.ssh_profile.username}@{self.ssh_profile.host}")
            cmd.append(shlex.join(args))
            return cmd
        return list(args)

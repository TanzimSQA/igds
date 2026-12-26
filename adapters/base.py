"""Base contract for all IGDS tool adapters and plugins."""
from __future__ import annotations

import platform
import shutil
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from core.process_manager import ProcessManager, ProcessResult
from core.scope_validator import NormalizedTarget, ScopeValidator
from integrations.env_manager import EnvironmentManager


@dataclass
class AdapterResult:
    tool_id: str
    target: str
    scan_type: str
    mode: str
    environment: str
    status: str  # completed | failed | cancelled | timed_out | skipped | restricted
    exit_code: int = 0
    duration_seconds: float = 0.0
    findings: list[dict[str, Any]] = field(default_factory=list)
    raw_stdout: str = ""
    raw_stderr: str = ""
    error: str = ""


class ToolAdapter(ABC):
    """Abstract base class defining how IGDS executes and parses a tool."""

    tool_id: str = ""
    name: str = ""
    executable: str = ""
    category: str = ""
    supported_modes: list[str] = ["active"]
    requires_root: bool = False
    restricted: bool = False
    version_args: list[str] = ["--version"]
    version_signature: str = ""

    def is_installed(self, env_mgr: EnvironmentManager, env_id: str) -> tuple[bool, str]:
        """Check whether the tool binary exists in the selected environment and verify signature."""
        env = env_mgr.get_env(env_id)
        if env.kind in ("windows_local", "native_linux"):
            path = shutil.which(self.executable)
            if not path:
                return False, ""
            if self.version_signature:
                ver = self.detect_version(env_mgr, env_id)
                if self.version_signature.lower() not in ver.lower():
                    return False, f"wrong_variant:{ver[:80]}"
            return True, path
        # WSL / SSH check via `command -v`
        pm = ProcessManager()
        wrapped = env_mgr.wrap_command(env_id, ["sh", "-c", f"command -v {self.executable}"])
        res = pm.run(wrapped, timeout=8, environment=env_id)
        if res.returncode == 0 and res.stdout.strip():
            return True, res.stdout.strip().splitlines()[0]
        return False, ""

    def detect_version(self, env_mgr: EnvironmentManager, env_id: str) -> str:
        pm = ProcessManager()
        wrapped = env_mgr.wrap_command(env_id, [self.executable, *self.version_args])
        res = pm.run(wrapped, timeout=6, environment=env_id)
        combined = (res.stdout + "\n" + res.stderr).strip()
        return combined.splitlines()[0][:140] if combined else ""

    def validate_input(self, target: NormalizedTarget) -> tuple[bool, str]:
        return True, ""

    @abstractmethod
    def build_command(self, target: NormalizedTarget, *, mode: str = "active", env_kind: str = "windows_local") -> list[str]:
        """Build safe argument array (no shell interpolation)."""

    @abstractmethod
    def parse_output(self, result: ProcessResult, *, project: str, target: str, scan_type: str) -> list[dict[str, Any]]:
        """Parse stdout/stderr into normalized IGDS finding dicts."""

    def execute(
        self,
        *,
        target: NormalizedTarget,
        project: str,
        scan_type: str,
        mode: str,
        env_mgr: EnvironmentManager,
        env_id: str,
        pm: ProcessManager,
        timeout: int = 120,
        run_id: str = "",
        cancel_event: threading.Event | None = None,
        scope_validator: ScopeValidator | None = None,
    ) -> AdapterResult:
        if self.restricted:
            return AdapterResult(
                tool_id=self.tool_id,
                target=target.value,
                scan_type=scan_type,
                mode=mode,
                environment=env_id,
                status="restricted",
                error=f"Tool '{self.name}' is flagged as restricted and disabled in standard workflows.",
            )
        ok, msg = self.validate_input(target)
        if not ok:
            return AdapterResult(
                tool_id=self.tool_id,
                target=target.value,
                scan_type=scan_type,
                mode=mode,
                environment=env_id,
                status="skipped",
                error=msg,
            )
        env = env_mgr.get_env(env_id)
        raw_cmd = self.build_command(target, mode=mode, env_kind=env.kind)
        wrapped = env_mgr.wrap_command(env_id, raw_cmd)
        proc_res = pm.run(
            wrapped,
            run_id=run_id,
            timeout=timeout,
            environment=env_id,
            cancel_event=cancel_event,
        )
        if proc_res.cancelled:
            return AdapterResult(
                tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
                environment=env_id, status="cancelled", exit_code=proc_res.returncode,
                duration_seconds=proc_res.duration_seconds, error=proc_res.error,
            )
        if proc_res.timed_out:
            return AdapterResult(
                tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
                environment=env_id, status="timed_out", exit_code=proc_res.returncode,
                duration_seconds=proc_res.duration_seconds, error=proc_res.error,
            )
        if proc_res.error:
            return AdapterResult(
                tool_id=self.tool_id, target=target.value, scan_type=scan_type, mode=mode,
                environment=env_id, status="failed", exit_code=proc_res.returncode,
                duration_seconds=proc_res.duration_seconds, raw_stderr=proc_res.stderr,
                error=proc_res.error,
            )
        findings = self.parse_output(proc_res, project=project, target=target.value, scan_type=scan_type)
        status = "completed" if proc_res.returncode == 0 or findings else "failed"
        return AdapterResult(
            tool_id=self.tool_id,
            target=target.value,
            scan_type=scan_type,
            mode=mode,
            environment=env_id,
            status=status,
            exit_code=proc_res.returncode,
            duration_seconds=proc_res.duration_seconds,
            findings=findings,
            raw_stdout=proc_res.stdout[:8000],
            raw_stderr=proc_res.stderr[:2000],
            error="" if status == "completed" else (proc_res.stderr[:300] or f"Exited with code {proc_res.returncode}"),
        )


def is_windows_local(env_kind: str) -> bool:
    return env_kind == "windows_local" or (env_kind == "local" and platform.system().lower() == "windows")

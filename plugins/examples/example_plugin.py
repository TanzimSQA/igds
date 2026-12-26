"""Example IGDS plugin adapter showing how to integrate a new tool safely."""
from __future__ import annotations

from typing import Any

from adapters.base import ToolAdapter
from core.process_manager import ProcessResult
from core.scope_validator import NormalizedTarget, extract_host


class ExampleEchoBannerPlugin(ToolAdapter):
    """Minimal template plugin. Copy to plugins/<name>.py and trust it in config.json."""

    tool_id = "example-plugin"
    name = "Example Banner Plugin"
    executable = "python"
    category = "osint"
    supported_modes = ["passive"]
    requires_root = False
    restricted = False

    def build_command(
        self, target: NormalizedTarget, *, mode: str = "passive", env_kind: str = "windows_local"
    ) -> list[str]:
        return ["python", "-c", f"print('target={extract_host(target)}')"]

    def parse_output(
        self, result: ProcessResult, *, project: str, target: str, scan_type: str
    ) -> list[dict[str, Any]]:
        out = result.stdout.strip()
        if not out:
            return []
        return [{
            "project": project,
            "target": target,
            "finding_type": "metadata",
            "value": out,
            "source_tool": self.tool_id,
            "scan_type": scan_type,
            "scope_status": "authorized",
            "confidence": "observed",
            "evidence": {"raw": out},
            "tags": ["plugin", "example"],
        }]

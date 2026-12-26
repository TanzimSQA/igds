"""Central tool catalog and adapter registry."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from adapters.base import ToolAdapter
from adapters.builtin_adapters import get_builtin_adapters
from app.config import CATALOG_DIR
from integrations.env_manager import EnvironmentManager


class ToolRegistry:
    """Loads tool_catalog.json, license_registry.json, and registers adapters."""

    def __init__(self, catalog_dir: Path | None = None) -> None:
        self.catalog_dir = catalog_dir or CATALOG_DIR
        self.catalog: list[dict[str, Any]] = []
        self.catalog_by_id: dict[str, dict[str, Any]] = {}
        self.licenses: dict[str, dict[str, Any]] = {}
        self.adapters: dict[str, ToolAdapter] = {}
        self._load_catalog()
        for adapter in get_builtin_adapters():
            self.register_adapter(adapter)

    def _load_catalog(self) -> None:
        lic_file = self.catalog_dir / "license_registry.json"
        if lic_file.exists():
            raw = json.loads(lic_file.read_text(encoding="utf-8"))
            self.licenses = raw.get("licenses", {})
        cat_file = self.catalog_dir / "tool_catalog.json"
        if cat_file.exists():
            raw = json.loads(cat_file.read_text(encoding="utf-8"))
            self.catalog = raw.get("tools", [])
            self.catalog_by_id = {t["id"]: t for t in self.catalog}

    def register_adapter(self, adapter: ToolAdapter) -> None:
        if adapter.tool_id:
            self.adapters[adapter.tool_id] = adapter

    def get_adapter(self, tool_id: str) -> ToolAdapter | None:
        return self.adapters.get(tool_id)

    def get_tool(self, tool_id: str) -> dict[str, Any] | None:
        return self.catalog_by_id.get(tool_id)

    def detect_all_status(self, env_mgr: EnvironmentManager, env_id: str) -> list[dict[str, Any]]:
        """Return enriched catalog rows with installed status, version, and license info."""
        import shutil

        rows: list[dict[str, Any]] = []
        env = env_mgr.get_env(env_id)
        for item in self.catalog:
            tid = item["id"]
            adapter = self.adapters.get(tid)
            installed = False
            location = ""
            version = ""
            if adapter is not None:
                installed, location = adapter.is_installed(env_mgr, env_id)
                if installed and not location.startswith("built-in"):
                    version = adapter.detect_version(env_mgr, env_id)
                elif location == "built-in":
                    version = adapter.detect_version(env_mgr, env_id)
            elif env.kind in ("windows_local", "native_linux"):
                exe = item.get("executable", "")
                path = shutil.which(exe) if exe else None
                if path:
                    installed = True
                    location = path

            lic_key = item.get("license", "Unknown")
            lic_meta = self.licenses.get(lic_key, {})
            row = dict(item)
            row["installed"] = installed
            row["location"] = location
            row["version"] = version
            row["has_adapter"] = adapter is not None
            row["osi_approved"] = bool(lic_meta.get("osi_approved", False))
            row["license_category"] = lic_meta.get("category", "unverified")
            row["environment"] = env_id
            rows.append(row)
        return rows

    def filter_tools(self, rows: list[dict[str, Any]], *, search: str = "", category: str = "all") -> list[dict[str, Any]]:
        q = search.strip().lower()
        cat = category.strip().lower()
        out: list[dict[str, Any]] = []
        for r in rows:
            if cat == "installed" and not r.get("installed"):
                continue
            elif cat == "missing" and r.get("installed"):
                continue
            elif cat == "kali" and r.get("source_group") != "kali_baseline":
                continue
            elif cat == "opensource" and not r.get("osi_approved"):
                continue
            elif cat == "restricted" and not r.get("restricted"):
                continue
            elif cat not in ("all", "installed", "missing", "kali", "opensource", "restricted"):
                if r.get("category", "").lower() != cat:
                    continue
            if q:
                hay = " ".join([
                    str(r.get("name", "")),
                    str(r.get("id", "")),
                    str(r.get("description", "")),
                    str(r.get("category", "")),
                    str(r.get("license", "")),
                ]).lower()
                if q not in hay:
                    continue
            out.append(r)
        return out

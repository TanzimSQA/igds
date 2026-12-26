"""Opt-in plugin loader preventing untrusted automatic code execution."""
from __future__ import annotations

import importlib.util
import inspect
from pathlib import Path

from adapters.base import ToolAdapter
from adapters.registry import ToolRegistry


class PluginManager:
    """Discovers plugins on disk and only loads explicitly trusted ones."""

    def __init__(self, plugins_dir: Path) -> None:
        self.plugins_dir = Path(plugins_dir)
        self.plugins_dir.mkdir(parents=True, exist_ok=True)

    def discover_plugins(self) -> list[Path]:
        return sorted(
            p for p in self.plugins_dir.glob("*.py")
            if p.name != "__init__.py" and not p.name.startswith("_")
        )

    def load_trusted(
        self,
        registry: ToolRegistry,
        *,
        enabled: bool,
        trusted_names: list[str],
    ) -> list[str]:
        if not enabled or not trusted_names:
            return []
        loaded: list[str] = []
        allowed = set(trusted_names)
        for path in self.discover_plugins():
            if path.stem not in allowed and path.name not in allowed:
                continue
            spec = importlib.util.spec_from_file_location(f"igds_plugin_{path.stem}", str(path))
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            for _, obj in inspect.getmembers(mod, inspect.isclass):
                if issubclass(obj, ToolAdapter) and obj is not ToolAdapter and getattr(obj, "tool_id", ""):
                    registry.register_adapter(obj())
                    loaded.append(obj.tool_id)
        return loaded

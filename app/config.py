"""Centralized Pydantic configuration for IGDS."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CATALOG_DIR = PROJECT_ROOT / "catalog"
DATABASE_DIR = PROJECT_ROOT / "database"
REPORTS_DIR = PROJECT_ROOT / "reports" / "output"
LOGS_DIR = PROJECT_ROOT / "logs"
PLUGINS_DIR = PROJECT_ROOT / "plugins"
CONFIG_PATH = PROJECT_ROOT / "config.json"


class SSHProfile(BaseModel):
    """Explicitly configured authorized SSH Linux target."""
    name: str = ""
    host: str = ""
    port: int = Field(default=22, ge=1, le=65535)
    username: str = ""
    key_path: str = ""
    enabled: bool = False


class SafetyConfig(BaseModel):
    """Mandatory application-level safety defaults."""
    default_mode: Literal["passive", "active"] = "passive"
    max_concurrent_scans: int = Field(default=2, ge=1, le=6)
    default_timeout_seconds: int = Field(default=120, ge=5, le=1800)
    max_cidr_prefix_ipv4: int = Field(default=24, ge=16, le=32)
    allow_restricted_tools: bool = False
    require_scope_confirmation: bool = True
    rate_limit_delay_ms: int = Field(default=250, ge=0, le=10000)


class IGDSConfig(BaseModel):
    """Top-level IGDS application configuration."""
    app_name: str = "Information Gathering & Discovery Suite (IGDS)"
    version: str = "1.0.0"
    db_path: str = str(DATABASE_DIR / "igds.sqlite")
    preferred_environment: Literal["auto", "local", "wsl", "native_linux", "ssh"] = "auto"
    preferred_wsl_distro: str = ""
    ssh_profile: SSHProfile = Field(default_factory=SSHProfile)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    enable_plugins: bool = False  # Never auto-execute untrusted plugins
    trusted_plugins: list[str] = Field(default_factory=list)
    theme: Literal["dark"] = "dark"


def load_config(path: Path | None = None) -> IGDSConfig:
    target = path or CONFIG_PATH
    if target.exists():
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            return IGDSConfig.model_validate(raw)
        except Exception:
            return IGDSConfig()
    return IGDSConfig()


def save_config(cfg: IGDSConfig, path: Path | None = None) -> Path:
    target = path or CONFIG_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(cfg.model_dump_json(indent=2), encoding="utf-8")
    return target

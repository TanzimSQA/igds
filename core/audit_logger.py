"""Structured JSONL audit logger with secret/token sanitization."""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|token|password|passwd|secret|authorization)\s*([:=])\s*([^\s,;'\"]+)"
)


def sanitize_text(text: str) -> str:
    """Redact obvious secrets/tokens from logs and error messages."""
    if not text:
        return ""
    return _SECRET_RE.sub(r"\1\2[REDACTED]", text)


class AuditLogger:
    """Thread-safe append-only JSONL audit log."""

    def __init__(self, log_path: Path | str) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def log(
        self,
        event: str,
        *,
        project: str = "",
        target: str = "",
        tool: str = "",
        environment: str = "",
        status: str = "info",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "status": status,
            "project": project,
            "target": sanitize_text(target),
            "tool": tool,
            "environment": environment,
            "details": _sanitize_obj(details or {}),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return record

    def read_recent(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        out: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return list(reversed(out))


def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, dict):
        return {str(k): _sanitize_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_obj(x) for x in obj]
    return obj

"""Common structured output parsing helpers (JSON, JSONL, CSV)."""
from __future__ import annotations

import csv
import io
import json
from typing import Any


def parse_json_safe(text: str) -> Any:
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def parse_jsonl_safe(text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            continue
    return records


def parse_csv_safe(text: str) -> list[dict[str, str]]:
    text = (text or "").strip()
    if not text:
        return []
    reader = csv.DictReader(io.StringIO(text))
    return [dict(row) for row in reader]

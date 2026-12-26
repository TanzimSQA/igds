"""Unified finding schema, validation, deduplication, and storage engine."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from database.db import Database

FindingType = Literal[
    "discovered_host",
    "ip_address",
    "domain",
    "subdomain",
    "open_service",
    "dns_record",
    "technology",
    "ssl_tls",
    "email_config",
    "smb_share",
    "snmp_info",
    "route_hop",
    "waf",
    "metadata",
    "error",
]


class NormalizedFinding(BaseModel):
    """Common schema for all IGDS reconnaissance findings."""
    project: str
    target: str
    finding_type: str
    value: str
    source_tool: str
    scan_type: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scope_status: Literal["authorized", "out_of_scope", "unverified"] = "authorized"
    confidence: Literal["high", "medium", "low", "observed", "inferred", "unverified"] = "observed"
    evidence: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)


def compute_dedup_key(project_id: int, finding: NormalizedFinding) -> str:
    """Deterministic key preventing duplicate findings per project."""
    raw = f"{project_id}|{finding.target.lower()}|{finding.finding_type.lower()}|{finding.value.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ResultEngine:
    """Validates, deduplicates, and persists normalized tool results."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def store_findings(
        self,
        project_id: int,
        scan_id: int | None,
        findings: list[NormalizedFinding | dict[str, Any]],
    ) -> dict[str, int]:
        inserted = 0
        duplicates = 0
        invalid = 0
        for item in findings:
            try:
                model = item if isinstance(item, NormalizedFinding) else NormalizedFinding.model_validate(item)
            except Exception:
                invalid += 1
                continue
            if not model.value or not model.value.strip():
                invalid += 1
                continue
            key = compute_dedup_key(project_id, model)
            is_new = self.db.insert_finding(
                dedup_key=key,
                project_id=project_id,
                scan_id=scan_id,
                target=model.target,
                finding_type=model.finding_type,
                value=model.value.strip(),
                source_tool=model.source_tool,
                scan_type=model.scan_type,
                timestamp=model.timestamp,
                scope_status=model.scope_status,
                confidence=model.confidence,
                evidence=model.evidence,
                tags=model.tags,
            )
            if is_new:
                inserted += 1
            else:
                duplicates += 1
        return {"inserted": inserted, "duplicates": duplicates, "invalid": invalid}

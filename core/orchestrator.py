"""Central scan orchestrator combining scope enforcement, safe execution, auditing, and result storage."""
from __future__ import annotations

import threading
import uuid
from typing import Any

from adapters.base import AdapterResult
from adapters.registry import ToolRegistry
from core.audit_logger import AuditLogger
from core.process_manager import ProcessManager
from core.result_engine import ResultEngine
from core.scope_validator import ScopeValidator
from database.db import Database
from integrations.env_manager import EnvironmentManager


class ScanOrchestrator:
    """Runs authorized discovery tasks through validated adapters and stores results."""

    def __init__(
        self,
        *,
        db: Database,
        registry: ToolRegistry,
        result_engine: ResultEngine,
        env_mgr: EnvironmentManager,
        process_mgr: ProcessManager,
        audit_logger: AuditLogger,
    ) -> None:
        self.db = db
        self.registry = registry
        self.result_engine = result_engine
        self.env_mgr = env_mgr
        self.process_mgr = process_mgr
        self.audit_logger = audit_logger

    def run_tool_scan(
        self,
        *,
        project_id: int,
        target: str,
        tool_id: str,
        scan_type: str,
        mode: str = "passive",
        env_id: str = "local",
        timeout: int = 120,
        max_ipv4_prefix: int = 24,
        allow_restricted: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        proj = self.db.get_project(project_id)
        if not proj:
            raise ValueError(f"Project ID {project_id} not found.")

        allowlist = [t["normalized_value"] for t in self.db.list_targets(project_id)]
        validator = ScopeValidator(
            allowlist,
            authorization_confirmed=bool(proj.get("authorization_confirmed", 0)),
            max_ipv4_prefix=max_ipv4_prefix,
            allow_subdomains=bool(proj.get("allow_subdomains", 0)),
        )
        check = validator.validate(target, mode=mode, resolve_dns=False)
        if not check.allowed or check.normalized is None:
            self.audit_logger.log(
                "scope_rejected",
                project=proj["name"],
                target=target,
                tool=tool_id,
                environment=env_id,
                status="blocked",
                details={"reason": check.reason, "mode": mode},
            )
            return {
                "status": "blocked",
                "tool_id": tool_id,
                "target": target,
                "error": check.reason,
                "inserted": 0,
                "duplicates": 0,
            }

        adapter = self.registry.get_adapter(tool_id)
        if adapter is None:
            msg = f"No executable adapter registered for '{tool_id}'."
            return {"status": "skipped", "tool_id": tool_id, "target": target, "error": msg, "inserted": 0, "duplicates": 0}

        if adapter.restricted and not allow_restricted:
            msg = f"Tool '{adapter.name}' is restricted and disabled in standard workflows."
            self.audit_logger.log("restricted_blocked", project=proj["name"], target=target, tool=tool_id, status="blocked")
            return {"status": "restricted", "tool_id": tool_id, "target": target, "error": msg, "inserted": 0, "duplicates": 0}

        run_id = uuid.uuid4().hex[:12]
        scan_id = self.db.create_scan(
            run_id=run_id,
            project_id=project_id,
            target=check.normalized.value,
            tool_id=tool_id,
            scan_type=scan_type,
            mode=mode,
            environment=env_id,
            status="running",
        )
        self.audit_logger.log(
            "scan_started",
            project=proj["name"],
            target=check.normalized.value,
            tool=tool_id,
            environment=env_id,
            status="running",
            details={"run_id": run_id, "scan_type": scan_type, "mode": mode},
        )

        res: AdapterResult = adapter.execute(
            target=check.normalized,
            project=proj["name"],
            scan_type=scan_type,
            mode=mode,
            env_mgr=self.env_mgr,
            env_id=env_id,
            pm=self.process_mgr,
            timeout=timeout,
            run_id=run_id,
            cancel_event=cancel_event,
            scope_validator=validator,
        )

        counts = self.result_engine.store_findings(project_id, scan_id, res.findings)
        self.db.finish_scan(
            scan_id,
            status=res.status,
            exit_code=res.exit_code,
            duration_seconds=res.duration_seconds,
            findings_count=counts["inserted"],
            error=res.error,
        )
        self.audit_logger.log(
            "scan_finished",
            project=proj["name"],
            target=check.normalized.value,
            tool=tool_id,
            environment=env_id,
            status=res.status,
            details={
                "run_id": run_id,
                "exit_code": res.exit_code,
                "duration": res.duration_seconds,
                "inserted": counts["inserted"],
                "duplicates": counts["duplicates"],
                "error": res.error,
            },
        )
        return {
            "run_id": run_id,
            "scan_id": scan_id,
            "status": res.status,
            "tool_id": tool_id,
            "target": check.normalized.value,
            "duration_seconds": res.duration_seconds,
            "exit_code": res.exit_code,
            "inserted": counts["inserted"],
            "duplicates": counts["duplicates"],
            "error": res.error,
        }

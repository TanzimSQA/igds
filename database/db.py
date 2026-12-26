"""SQLite WAL database layer for IGDS projects, targets, scans, findings, and backups."""
from __future__ import annotations

import json
import shutil
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT DEFAULT '',
    authorization_confirmed INTEGER NOT NULL DEFAULT 0,
    allow_subdomains INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    raw_value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    target_type TEXT NOT NULL,
    is_private INTEGER NOT NULL DEFAULT 0,
    added_at TEXT NOT NULL,
    UNIQUE(project_id, normalized_value),
    FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL UNIQUE,
    project_id INTEGER NOT NULL,
    target TEXT NOT NULL,
    tool_id TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    mode TEXT NOT NULL,
    environment TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER,
    duration_seconds REAL DEFAULT 0,
    findings_count INTEGER DEFAULT 0,
    error TEXT DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT '',
    FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT NOT NULL UNIQUE,
    project_id INTEGER NOT NULL,
    scan_id INTEGER,
    target TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    value TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    scope_status TEXT NOT NULL,
    confidence TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    tags_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_type ON findings(finding_type);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Thread-safe SQLite manager with WAL mode and backup/restore helpers."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()
            self._ensure_default_project()

    def _ensure_default_project(self) -> None:
        cur = self._conn.execute("SELECT id FROM projects LIMIT 1")
        if cur.fetchone() is None:
            self._conn.execute(
                "INSERT INTO projects (name, description, authorization_confirmed, created_at) VALUES (?, ?, ?, ?)",
                (
                    "Default Lab Project",
                    "Local authorized lab / learning inventory. Add targets and confirm authorization before active scans.",
                    0,
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- Projects ----------
    def list_projects(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, name, description, authorization_confirmed, allow_subdomains, created_at FROM projects ORDER BY id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM projects WHERE id = ?", (project_id,)
            ).fetchone()
            return dict(row) if row else None

    def create_project(
        self, name: str, description: str = "", authorization_confirmed: bool = False, allow_subdomains: bool = False
    ) -> int:
        clean = name.strip()
        if not clean:
            raise ValueError("Project name cannot be empty.")
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO projects (name, description, authorization_confirmed, allow_subdomains, created_at) VALUES (?, ?, ?, ?, ?)",
                (clean, description.strip(), int(authorization_confirmed), int(allow_subdomains), utc_now_iso()),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def update_project_auth(self, project_id: int, confirmed: bool, allow_subdomains: bool | None = None) -> None:
        with self._lock:
            if allow_subdomains is None:
                self._conn.execute(
                    "UPDATE projects SET authorization_confirmed = ? WHERE id = ?",
                    (int(confirmed), project_id),
                )
            else:
                self._conn.execute(
                    "UPDATE projects SET authorization_confirmed = ?, allow_subdomains = ? WHERE id = ?",
                    (int(confirmed), int(allow_subdomains), project_id),
                )
            self._conn.commit()

    def delete_project(self, project_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            self._conn.commit()

    # ---------- Targets ----------
    def list_targets(self, project_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM targets WHERE project_id = ? ORDER BY id DESC", (project_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def add_target(
        self, project_id: int, raw_value: str, normalized_value: str, target_type: str, is_private: bool
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO targets
                (project_id, raw_value, normalized_value, target_type, is_private, added_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (project_id, raw_value, normalized_value, target_type, int(is_private), utc_now_iso()),
            )
            self._conn.commit()
            if cur.lastrowid:
                return int(cur.lastrowid)
            row = self._conn.execute(
                "SELECT id FROM targets WHERE project_id = ? AND normalized_value = ?",
                (project_id, normalized_value),
            ).fetchone()
            return int(row["id"]) if row else 0

    def delete_target(self, target_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM targets WHERE id = ?", (target_id,))
            self._conn.commit()

    # ---------- Scans ----------
    def create_scan(
        self,
        *,
        run_id: str,
        project_id: int,
        target: str,
        tool_id: str,
        scan_type: str,
        mode: str,
        environment: str,
        status: str = "running",
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO scans
                (run_id, project_id, target, tool_id, scan_type, mode, environment, status, started_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, project_id, target, tool_id, scan_type, mode, environment, status, utc_now_iso()),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def finish_scan(
        self,
        scan_id: int,
        *,
        status: str,
        exit_code: int | None = None,
        duration_seconds: float = 0.0,
        findings_count: int = 0,
        error: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE scans
                SET status = ?, exit_code = ?, duration_seconds = ?, findings_count = ?, error = ?, finished_at = ?
                WHERE id = ?
                """,
                (status, exit_code, duration_seconds, findings_count, error, utc_now_iso(), scan_id),
            )
            self._conn.commit()

    def list_scans(self, project_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if project_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM scans WHERE project_id = ? ORDER BY id DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    # ---------- Findings ----------
    def insert_finding(
        self,
        *,
        dedup_key: str,
        project_id: int,
        scan_id: int | None,
        target: str,
        finding_type: str,
        value: str,
        source_tool: str,
        scan_type: str,
        timestamp: str,
        scope_status: str,
        confidence: str,
        evidence: dict[str, Any],
        tags: list[str],
    ) -> bool:
        """Insert a finding; returns True if new, False if duplicate."""
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO findings
                (dedup_key, project_id, scan_id, target, finding_type, value, source_tool,
                 scan_type, timestamp, scope_status, confidence, evidence_json, tags_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dedup_key,
                    project_id,
                    scan_id,
                    target,
                    finding_type,
                    value,
                    source_tool,
                    scan_type,
                    timestamp,
                    scope_status,
                    confidence,
                    json.dumps(evidence, ensure_ascii=False),
                    json.dumps(tags, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def list_findings(
        self,
        project_id: int | None = None,
        finding_type: str | None = None,
        search: str = "",
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if finding_type and finding_type != "all":
            clauses.append("finding_type = ?")
            params.append(finding_type)
        if search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(value LIKE ? OR target LIKE ? OR source_tool LIKE ? OR evidence_json LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM findings {where} ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["evidence"] = json.loads(d.pop("evidence_json", "{}"))
                except json.JSONDecodeError:
                    d["evidence"] = {}
                try:
                    d["tags"] = json.loads(d.pop("tags_json", "[]"))
                except json.JSONDecodeError:
                    d["tags"] = []
                out.append(d)
            return out

    def get_dashboard_stats(self, project_id: int | None = None) -> dict[str, int]:
        where = "WHERE project_id = ?" if project_id is not None else ""
        params = (project_id,) if project_id is not None else ()
        with self._lock:
            def _count(ft: str | tuple[str, ...]) -> int:
                if isinstance(ft, tuple):
                    ph = ",".join("?" for _ in ft)
                    extra = f"finding_type IN ({ph})"
                    p = params + ft
                else:
                    extra = "finding_type = ?"
                    p = params + (ft,)
                sql = (
                    f"SELECT COUNT(*) AS c FROM findings {where} AND {extra}"
                    if where
                    else f"SELECT COUNT(*) AS c FROM findings WHERE {extra}"
                )
                return int(self._conn.execute(sql, p).fetchone()["c"])

            scans_sql = (
                f"SELECT COUNT(*) AS c FROM scans {where} AND status='completed'"
                if where
                else "SELECT COUNT(*) AS c FROM scans WHERE status='completed'"
            )
            completed_scans = int(self._conn.execute(scans_sql, params).fetchone()["c"])
            return {
                "hosts": _count("discovered_host"),
                "ips": _count("ip_address"),
                "domains": _count(("domain", "subdomain")),
                "services": _count("open_service"),
                "dns_records": _count("dns_record"),
                "technologies": _count("technology"),
                "ssl_findings": _count("ssl_tls"),
                "completed_scans": completed_scans,
            }

    # ---------- Backup / Restore ----------
    def backup_to(self, dest_path: str | Path) -> Path:
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._conn.commit()
            with sqlite3.connect(str(dest)) as backup_conn:
                self._conn.backup(backup_conn)
        return dest

    def restore_from(self, src_path: str | Path) -> None:
        src = Path(src_path)
        if not src.exists():
            raise FileNotFoundError(f"Backup file not found: {src}")
        with self._lock:
            self._conn.close()
            shutil.copy2(str(src), str(self.db_path))
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")

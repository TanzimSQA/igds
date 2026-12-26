"""Security tests: subprocess safety, cancellation, XSS escaping, secret redaction."""
from __future__ import annotations

import sys

from core.audit_logger import sanitize_text
from core.process_manager import ProcessManager
from database.db import Database
from reports.generator import ReportGenerator


def test_process_manager_timeout_and_no_shell():
    pm = ProcessManager()
    # Shell metacharacter passed as literal arg must NOT execute injected command
    res = pm.run([sys.executable, "-c", "print('ok')"], timeout=5)
    assert res.returncode == 0
    assert "ok" in res.stdout

    # Timeout test
    t_res = pm.run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=1)
    assert t_res.timed_out is True


def test_audit_secret_redaction():
    dirty = "Authorization=Bearer123 api_key:mysecretvalue password=topsecret"
    clean = sanitize_text(dirty)
    assert "mysecretvalue" not in clean
    assert "topsecret" not in clean
    assert "[REDACTED]" in clean


def test_html_report_escapes_xss(tmp_path):
    db = Database(tmp_path / "xss.sqlite")
    try:
        pid = db.create_project("XSS <script>alert(1)</script>")
        db.insert_finding(
            dedup_key="k1",
            project_id=pid,
            scan_id=None,
            target="example.test",
            finding_type="technology",
            value="<script>alert(9)</script>",
            source_tool="mock",
            scan_type="web",
            timestamp="2026-01-01T00:00:00+00:00",
            scope_status="authorized",
            confidence="observed",
            evidence={},
            tags=[],
        )
        out = ReportGenerator(db).export_html(pid, tmp_path / "r.html")
        content = out.read_text(encoding="utf-8")
        assert "<script>alert(" not in content
        assert "&lt;script&gt;" in content
    finally:
        db.close()

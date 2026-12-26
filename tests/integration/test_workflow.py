"""Integration tests: localhost HTTP probe, reporting (HTML/JSON/CSV/PDF), plugin loading."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from adapters.builtin_adapters import PythonHttpProbeAdapter
from adapters.registry import ToolRegistry
from app.config import PROJECT_ROOT
from core.plugin_manager import PluginManager
from core.process_manager import ProcessManager
from core.result_engine import ResultEngine
from core.scope_validator import ScopeValidator, normalize_target
from database.db import Database
from integrations.env_manager import EnvironmentManager
from reports.generator import ReportGenerator


class _LocalHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "IGDS-TestServer/1.0")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><head><title>Local Lab</title></head><body>OK</body></html>")

    def log_message(self, fmt, *args):
        return


def test_localhost_http_probe_and_reports(tmp_path):
    server = HTTPServer(("127.0.0.1", 0), _LocalHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    db = Database(tmp_path / "int.sqlite")
    try:
        pid = db.create_project("Localhost Test", authorization_confirmed=True)
        url = f"http://127.0.0.1:{port}"
        norm = normalize_target(url)
        db.add_target(pid, url, norm.value, norm.target_type, norm.is_private)
        sv = ScopeValidator([norm.value], authorization_confirmed=True)
        adapter = PythonHttpProbeAdapter()
        res = adapter.execute(
            target=norm,
            project="Localhost Test",
            scan_type="web",
            mode="active",
            env_mgr=EnvironmentManager(),
            env_id="local",
            pm=ProcessManager(),
            scope_validator=sv,
        )
        assert res.status == "completed"
        assert any("IGDS-TestServer/1.0" in f["value"] for f in res.findings)

        engine = ResultEngine(db)
        counts = engine.store_findings(pid, None, res.findings)
        assert counts["inserted"] >= 2

        rg = ReportGenerator(db)
        assert rg.export_json(pid, tmp_path / "r.json").exists()
        assert rg.export_csv(pid, tmp_path / "r.csv").exists()
        html_p = rg.export_html(pid, tmp_path / "r.html")
        assert html_p.exists() and "IGDS-TestServer/1.0" in html_p.read_text(encoding="utf-8")
        pdf_p = rg.export_pdf(pid, tmp_path / "r.pdf")
        assert pdf_p.exists() and pdf_p.stat().st_size > 500
    finally:
        server.shutdown()
        db.close()


def test_plugin_loader_is_opt_in():
    pm = PluginManager(PROJECT_ROOT / "plugins" / "examples")
    reg = ToolRegistry()
    # Disabled by default
    assert pm.load_trusted(reg, enabled=False, trusted_names=["example_plugin"]) == []
    # Explicitly enabled + trusted
    loaded = pm.load_trusted(reg, enabled=True, trusted_names=["example_plugin"])
    assert "example-plugin" in loaded
    assert reg.get_adapter("example-plugin") is not None

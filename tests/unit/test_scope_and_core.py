"""Unit tests for scope validation, target normalization, result engine, and DB backup/restore."""
from __future__ import annotations

import pytest

from core.result_engine import ResultEngine
from core.scope_validator import ScopeValidator, normalize_target
from database.db import Database


def test_normalize_valid_targets():
    assert normalize_target("192.0.2.10").target_type == "ip"
    assert normalize_target("192.168.1.0/24").is_private is True
    assert normalize_target("EXAMPLE.TEST.").value == "example.test"
    assert normalize_target("http://127.0.0.1:8080/app").target_type == "url"


def test_normalize_rejects_wildcard_and_shell_meta():
    with pytest.raises(ValueError):
        normalize_target("*.example.test")
    with pytest.raises(ValueError):
        normalize_target("example.test; whoami")
    with pytest.raises(ValueError):
        normalize_target("example.test | id")


def test_scope_validator_enforces_auth_and_allowlist():
    sv_unauth = ScopeValidator(["192.168.1.0/24"], authorization_confirmed=False)
    assert sv_unauth.validate("192.168.1.10", mode="active").allowed is False
    assert sv_unauth.validate("192.168.1.10", mode="passive").allowed is True

    sv_auth = ScopeValidator(["192.168.1.0/24", "example.test"], authorization_confirmed=True)
    assert sv_auth.validate("192.168.1.55", mode="active").allowed is True
    assert sv_auth.validate("10.0.0.5", mode="active").allowed is False
    assert sv_auth.validate("192.168.0.0/16", mode="active").allowed is False
    assert sv_auth.validate("sub.example.test", mode="active").allowed is False


def test_scope_validator_subdomain_flag():
    sv = ScopeValidator(["example.test"], authorization_confirmed=True, allow_subdomains=True)
    assert sv.validate("api.example.test", mode="active").allowed is True
    assert sv.validate("evil-example.test", mode="active").allowed is False


def test_database_dedup_and_backup_restore(tmp_path):
    db_file = tmp_path / "test.sqlite"
    backup_file = tmp_path / "backup.sqlite"
    db = Database(db_file)
    try:
        pid = db.create_project("Lab", authorization_confirmed=True)
        engine = ResultEngine(db)
        finding = {
            "project": "Lab",
            "target": "127.0.0.1",
            "finding_type": "discovered_host",
            "value": "127.0.0.1",
            "source_tool": "ping",
            "scan_type": "host_discovery",
        }
        r1 = engine.store_findings(pid, None, [finding, finding])
        assert r1["inserted"] == 1
        assert r1["duplicates"] == 1
        db.backup_to(backup_file)
        assert backup_file.exists()
        db.restore_from(backup_file)
        assert db.get_dashboard_stats(pid)["hosts"] == 1
    finally:
        db.close()

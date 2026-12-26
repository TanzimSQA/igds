"""Central IGDS application service wiring config, DB, registry, env, and orchestrator."""
from __future__ import annotations

from typing import Any

from adapters.registry import ToolRegistry
from app.config import IGDSConfig, LOGS_DIR, PLUGINS_DIR, load_config, save_config
from core.audit_logger import AuditLogger
from core.install_manager import InstallManager
from core.orchestrator import ScanOrchestrator
from core.plugin_manager import PluginManager
from core.process_manager import ProcessManager
from core.result_engine import ResultEngine
from core.scheduler import ScanScheduler
from database.db import Database
from integrations.env_manager import EnvironmentManager
from reports.generator import ReportGenerator

SCAN_MODULES: list[dict[str, Any]] = [
    {"id": "passive_osint", "label": "1. Passive OSINT", "mode": "passive", "tools": ["theharvester"]},
    {"id": "domain_recon", "label": "2. Domain Reconnaissance", "mode": "passive", "tools": ["nslookup", "dnsrecon", "theharvester"]},
    {"id": "subdomain", "label": "3. Subdomain Discovery", "mode": "passive", "tools": ["subfinder", "theharvester"]},
    {"id": "dns_enum", "label": "4. DNS Enumeration", "mode": "passive", "tools": ["nslookup", "dnsrecon", "dnsenum"]},
    {"id": "ip_discovery", "label": "5. IP Discovery", "mode": "passive", "tools": ["nslookup"]},
    {"id": "local_network", "label": "6. Local Network Discovery (Passive ARP)", "mode": "passive", "tools": ["arp-table"]},
    {"id": "host_discovery", "label": "7. Host Discovery", "mode": "active", "tools": ["ping", "fping", "nmap"]},
    {"id": "service_discovery", "label": "8. Port & Service Discovery", "mode": "active", "tools": ["nmap"]},
    {"id": "web", "label": "9. Web Technology Fingerprinting", "mode": "active", "tools": ["python-http-probe", "httpx-pd", "whatweb", "wafw00f"]},
    {"id": "ssl_tls", "label": "10. SSL/TLS Information Gathering", "mode": "active", "tools": ["openssl-tls", "sslscan"]},
    {"id": "smb", "label": "11. SMB Discovery", "mode": "active", "tools": ["enum4linux"]},
    {"id": "snmp", "label": "12. SNMP Discovery", "mode": "active", "tools": ["snmpcheck"]},
    {"id": "email_config", "label": "13. Email Domain Configuration (SPF/DMARC/MX)", "mode": "passive", "tools": ["python-dns-email"]},
    {"id": "metadata", "label": "14. Metadata Gathering", "mode": "passive", "tools": ["metagoofil"]},
    {"id": "route_discovery", "label": "15. Network Route Discovery", "mode": "active", "tools": ["tracert"]},
    {"id": "comprehensive_safe", "label": "16. Comprehensive Authorized Discovery (Staged)", "mode": "active",
     "tools": ["nslookup", "python-dns-email", "arp-table", "ping", "python-http-probe", "openssl-tls", "nmap"]},
]


class IGDSApplication:
    """Wires together all core IGDS subsystems cleanly."""

    def __init__(self, config: IGDSConfig | None = None) -> None:
        self.config = config or load_config()
        self.db = Database(self.config.db_path)
        self.audit_logger = AuditLogger(LOGS_DIR / "audit.jsonl")
        self.process_mgr = ProcessManager()
        self.env_mgr = EnvironmentManager(self.config.ssh_profile)
        self.registry = ToolRegistry()
        self.plugin_mgr = PluginManager(PLUGINS_DIR)
        self.loaded_plugins = self.plugin_mgr.load_trusted(
            self.registry,
            enabled=self.config.enable_plugins,
            trusted_names=self.config.trusted_plugins,
        )
        self.result_engine = ResultEngine(self.db)
        self.orchestrator = ScanOrchestrator(
            db=self.db,
            registry=self.registry,
            result_engine=self.result_engine,
            env_mgr=self.env_mgr,
            process_mgr=self.process_mgr,
            audit_logger=self.audit_logger,
        )
        self.scheduler = ScanScheduler(max_workers=self.config.safety.max_concurrent_scans)
        self.report_gen = ReportGenerator(self.db)
        self.install_mgr = InstallManager()
        self.active_env_id = self.env_mgr.preferred_env(
            self.config.preferred_environment, self.config.preferred_wsl_distro
        ).env_id

    def save_settings(self) -> None:
        save_config(self.config)
        self.env_mgr.refresh(self.config.ssh_profile)

    def shutdown(self) -> None:
        self.process_mgr.emergency_stop()
        self.scheduler.shutdown(wait=False)
        self.db.close()

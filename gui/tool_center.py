"""Searchable Tool Center with category filters and distro-aware install guidance."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.application import IGDSApplication

FILTERS = [
    ("All Tools", "all"),
    ("Installed Tools", "installed"),
    ("Missing Tools", "missing"),
    ("Kali Baseline (49)", "kali"),
    ("OSI Open-Source", "opensource"),
    ("Network Discovery", "network_discovery"),
    ("DNS Discovery", "dns_discovery"),
    ("Host Discovery", "host_discovery"),
    ("OSINT", "osint"),
    ("Web Reconnaissance", "web_recon"),
    ("SSL/TLS Discovery", "ssl_tls"),
    ("SMB Discovery", "smb_discovery"),
    ("SNMP Discovery", "snmp_discovery"),
    ("Restricted Tools", "restricted"),
]


class ToolCenterWidget(QWidget):
    def __init__(self, app_ctx: IGDSApplication) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self._all_rows: list[dict] = []
        self._filtered: list[dict] = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        top = QHBoxLayout()
        title = QLabel("Tool Center")
        title.setObjectName("SectionTitle")
        top.addWidget(title)
        top.addStretch()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search tool name, category, license...")
        self.search_box.setMinimumWidth(260)
        self.search_box.textChanged.connect(self._apply_filter)
        top.addWidget(self.search_box)

        self.filter_combo = QComboBox()
        for label, key in FILTERS:
            self.filter_combo.addItem(label, key)
        self.filter_combo.currentIndexChanged.connect(self._apply_filter)
        top.addWidget(self.filter_combo)

        btn_rescan = QPushButton("Re-detect Tools")
        btn_rescan.clicked.connect(self.reload_tools)
        top.addWidget(btn_rescan)
        layout.addLayout(top)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "Tool", "Category", "Status", "Version", "License", "Adapter", "Maintenance"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemSelectionChanged.connect(self._show_details)
        layout.addWidget(self.table, 3)

        self.detail_box = QPlainTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setMaximumHeight(170)
        self.detail_box.setPlaceholderText("Select a tool to inspect upstream repository, license notes, and distro-aware install command.")
        layout.addWidget(self.detail_box, 1)

    def reload_tools(self) -> list[dict]:
        self._all_rows = self.app_ctx.registry.detect_all_status(self.app_ctx.env_mgr, self.app_ctx.active_env_id)
        self._apply_filter()
        return self._all_rows

    def _apply_filter(self) -> None:
        cat = self.filter_combo.currentData() or "all"
        q = self.search_box.text()
        self._filtered = self.app_ctx.registry.filter_tools(self._all_rows, search=q, category=cat)
        self.table.setRowCount(len(self._filtered))
        for i, r in enumerate(self._filtered):
            status = "Installed" if r.get("installed") else "Missing"
            if r.get("restricted"):
                status += " [RESTRICTED]"
            adapter_txt = "Ready" if r.get("has_adapter") else r.get("adapter_status", "catalog_only")
            vals = [
                r.get("name", ""),
                r.get("category", ""),
                status,
                r.get("version", "") or "-",
                r.get("license", ""),
                adapter_txt,
                r.get("maintenance_status", ""),
            ]
            for col, val in enumerate(vals):
                self.table.setItem(i, col, QTableWidgetItem(str(val)))

    def _show_details(self) -> None:
        sel = self.table.currentRow()
        if sel < 0 or sel >= len(self._filtered):
            return
        t = self._filtered[sel]
        plan = self.app_ctx.install_mgr.plan_for_tool(t, self.app_ctx.env_mgr.local_linux)
        lines = [
            f"Tool: {t.get('name')} ({t.get('id')})",
            f"Description: {t.get('description')}",
            f"License: {t.get('license')} | OSI Open-Source: {t.get('osi_approved')}",
            f"Supported OS: {', '.join(t.get('supported_os', []))} | Scan Modes: {', '.join(t.get('scan_modes', []))}",
            f"Upstream: {t.get('upstream_url')}",
            f"Requires Root: {t.get('requires_root')} | Restricted: {t.get('restricted')}",
            f"Detected Path: {t.get('location') or 'Not installed in active environment'}",
            f"Est. Disk Size: ~{t.get('estimated_size_mb', 0)} MB",
            f"Distro Install ({plan.distro}): {plan.command or 'Not packaged for this OS; check official upstream repo.'}",
        ]
        if plan.alternatives:
            lines.append("Alternatives: " + " | ".join(plan.alternatives[:3]))
        if t.get("notes"):
            lines.append(f"Notes: {t.get('notes')}")
        self.detail_box.setPlainText("\n".join(lines))

"""Results Viewer displaying deduplicated findings with type filtering and search."""
from __future__ import annotations

import json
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


class ResultsViewerWidget(QWidget):
    def __init__(self, app_ctx: IGDSApplication, get_project_id) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self.get_project_id = get_project_id
        self._rows: list[dict] = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        top = QHBoxLayout()
        title = QLabel("Results Viewer")
        title.setObjectName("SectionTitle")
        top.addWidget(title)
        top.addStretch()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search findings...")
        self.search_box.textChanged.connect(self.refresh)
        top.addWidget(self.search_box)

        self.type_combo = QComboBox()
        for t in ["all", "discovered_host", "ip_address", "domain", "subdomain", "open_service",
                  "dns_record", "technology", "ssl_tls", "email_config", "waf", "route_hop", "smb_share", "snmp_info"]:
            self.type_combo.addItem(t, t)
        self.type_combo.currentIndexChanged.connect(self.refresh)
        top.addWidget(self.type_combo)

        btn_ref = QPushButton("Refresh")
        btn_ref.setObjectName("SecondaryBtn")
        btn_ref.clicked.connect(self.refresh)
        top.addWidget(btn_ref)
        layout.addLayout(top)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Type", "Value", "Target", "Source Tool", "Confidence", "Scope", "Timestamp"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemSelectionChanged.connect(self._show_evidence)
        layout.addWidget(self.table, 3)

        self.evidence_box = QPlainTextEdit()
        self.evidence_box.setReadOnly(True)
        self.evidence_box.setMaximumHeight(150)
        self.evidence_box.setPlaceholderText("Select a finding row to inspect structured evidence JSON.")
        layout.addWidget(self.evidence_box, 1)

    def refresh(self) -> None:
        pid = self.get_project_id()
        ft = self.type_combo.currentData() or "all"
        q = self.search_box.text()
        self._rows = self.app_ctx.db.list_findings(project_id=pid, finding_type=ft, search=q)
        self.table.setRowCount(len(self._rows))
        for i, f in enumerate(self._rows):
            vals = [
                f.get("finding_type", ""),
                f.get("value", ""),
                f.get("target", ""),
                f.get("source_tool", ""),
                f.get("confidence", ""),
                f.get("scope_status", ""),
                f.get("timestamp", ""),
            ]
            for col, val in enumerate(vals):
                self.table.setItem(i, col, QTableWidgetItem(str(val)))

    def _show_evidence(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._rows):
            return
        self.evidence_box.setPlainText(json.dumps(self._rows[row], indent=2, ensure_ascii=False))

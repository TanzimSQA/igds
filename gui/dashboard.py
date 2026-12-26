"""IGDS Dashboard view showing KPIs, tool summary, environment, and recent activity."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.application import IGDSApplication


class DashboardWidget(QWidget):
    def __init__(self, app_ctx: IGDSApplication) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self._tool_cache: list[dict] = []
        self._kpi_labels: dict[str, QLabel] = {}
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(14)

        top = QHBoxLayout()
        title = QLabel("Dashboard")
        title.setObjectName("SectionTitle")
        top.addWidget(title)
        top.addStretch()
        self.env_badge = QLabel("Environment: -")
        self.env_badge.setStyleSheet("color: #4ade80; font-weight: 600;")
        top.addWidget(self.env_badge)
        btn_refresh = QPushButton("Refresh")
        btn_refresh.setObjectName("SecondaryBtn")
        btn_refresh.clicked.connect(self.refresh)
        top.addWidget(btn_refresh)
        layout.addLayout(top)

        grid = QGridLayout()
        grid.setSpacing(10)
        kpi_defs = [
            ("hosts", "Discovered Hosts"),
            ("ips", "IP Addresses"),
            ("domains", "Domains / Subdomains"),
            ("services", "Open Services"),
            ("dns_records", "DNS Records"),
            ("technologies", "Technologies"),
            ("ssl_findings", "SSL/TLS Findings"),
            ("completed_scans", "Completed Scans"),
            ("installed_tools", "Installed Tools"),
            ("missing_tools", "Missing Tools"),
        ]
        for idx, (key, label) in enumerate(kpi_defs):
            card = QFrame()
            card.setObjectName("Card")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(12, 10, 12, 10)
            val_lbl = QLabel("0")
            val_lbl.setObjectName("KpiValue")
            name_lbl = QLabel(label)
            name_lbl.setObjectName("KpiLabel")
            cl.addWidget(val_lbl)
            cl.addWidget(name_lbl)
            self._kpi_labels[key] = val_lbl
            grid.addWidget(card, idx // 5, idx % 5)
        layout.addLayout(grid)

        act_lbl = QLabel("Recent Audit & Scan Activities")
        act_lbl.setStyleSheet("color: #93c5fd; font-weight: bold; margin-top: 6px;")
        layout.addWidget(act_lbl)

        self.activity_table = QTableWidget(0, 6)
        self.activity_table.setHorizontalHeaderLabels(["Timestamp", "Event", "Status", "Project", "Tool", "Target"])
        self.activity_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.activity_table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.activity_table, 1)

    def set_tool_cache(self, rows: list[dict]) -> None:
        self._tool_cache = rows

    def refresh(self, project_id: int | None = None) -> None:
        env = self.app_ctx.env_mgr.get_env(self.app_ctx.active_env_id)
        self.env_badge.setText(f"Environment: {env.label}")
        stats = self.app_ctx.db.get_dashboard_stats(project_id)
        for k, v in stats.items():
            if k in self._kpi_labels:
                self._kpi_labels[k].setText(str(v))

        if not self._tool_cache:
            self._tool_cache = self.app_ctx.registry.detect_all_status(self.app_ctx.env_mgr, self.app_ctx.active_env_id)
        installed = sum(1 for r in self._tool_cache if r.get("installed"))
        missing = len(self._tool_cache) - installed
        self._kpi_labels["installed_tools"].setText(str(installed))
        self._kpi_labels["missing_tools"].setText(str(missing))

        recent = self.app_ctx.audit_logger.read_recent(40)
        self.activity_table.setRowCount(len(recent))
        for i, rec in enumerate(recent):
            for col, key in enumerate(["timestamp", "event", "status", "project", "tool", "target"]):
                self.activity_table.setItem(i, col, QTableWidgetItem(str(rec.get(key, ""))))

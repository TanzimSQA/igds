"""Target & Project Management with explicit scope allowlist and authorization confirmation."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.application import IGDSApplication
from core.scope_validator import normalize_target


class TargetManagerWidget(QWidget):
    def __init__(self, app_ctx: IGDSApplication, on_project_changed=None) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self.on_project_changed = on_project_changed
        self._build_ui()
        self.reload_projects()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        title = QLabel("Target & Scope Management")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        proj_row = QHBoxLayout()
        proj_row.addWidget(QLabel("Active Project:"))
        self.project_combo = QComboBox()
        self.project_combo.setMinimumWidth(240)
        self.project_combo.currentIndexChanged.connect(self._on_proj_selected)
        proj_row.addWidget(self.project_combo)

        self.new_proj_input = QLineEdit()
        self.new_proj_input.setPlaceholderText("New project name...")
        proj_row.addWidget(self.new_proj_input)
        btn_create_proj = QPushButton("Create Project")
        btn_create_proj.clicked.connect(self._create_project)
        proj_row.addWidget(btn_create_proj)
        layout.addLayout(proj_row)

        self.auth_checkbox = QCheckBox(
            "I confirm that I own these assets or have explicit written authorization to perform active discovery."
        )
        self.auth_checkbox.stateChanged.connect(self._save_auth_flags)
        layout.addWidget(self.auth_checkbox)

        self.subdomain_checkbox = QCheckBox(
            "Allow verified subdomains of explicitly listed domains within project scope"
        )
        self.subdomain_checkbox.stateChanged.connect(self._save_auth_flags)
        layout.addWidget(self.subdomain_checkbox)

        add_row = QHBoxLayout()
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Add authorized IP, CIDR (/24 min), domain, hostname, or URL (e.g. 127.0.0.1, example.test)")
        add_row.addWidget(self.target_input, 1)
        btn_add = QPushButton("Add Target")
        btn_add.clicked.connect(self._add_target)
        add_row.addWidget(btn_add)
        btn_del = QPushButton("Remove Selected")
        btn_del.setObjectName("DangerBtn")
        btn_del.clicked.connect(self._delete_target)
        add_row.addWidget(btn_del)
        layout.addLayout(add_row)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["ID", "Normalized Target", "Type", "Private/Lab", "Added At"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        layout.addWidget(self.table, 1)

    def current_project_id(self) -> int | None:
        return self.project_combo.currentData()

    def reload_projects(self, select_id: int | None = None) -> None:
        self.project_combo.blockSignals(True)
        self.project_combo.clear()
        projects = self.app_ctx.db.list_projects()
        idx_to_select = 0
        for i, p in enumerate(projects):
            self.project_combo.addItem(p["name"], p["id"])
            if select_id and p["id"] == select_id:
                idx_to_select = i
        self.project_combo.setCurrentIndex(idx_to_select)
        self.project_combo.blockSignals(False)
        self._on_proj_selected()

    def _on_proj_selected(self) -> None:
        pid = self.current_project_id()
        if pid is None:
            return
        proj = self.app_ctx.db.get_project(pid)
        if proj:
            self.auth_checkbox.blockSignals(True)
            self.subdomain_checkbox.blockSignals(True)
            self.auth_checkbox.setChecked(bool(proj["authorization_confirmed"]))
            self.subdomain_checkbox.setChecked(bool(proj["allow_subdomains"]))
            self.auth_checkbox.blockSignals(False)
            self.subdomain_checkbox.blockSignals(False)
        self.reload_targets()
        if self.on_project_changed:
            self.on_project_changed(pid)

    def reload_targets(self) -> None:
        pid = self.current_project_id()
        if pid is None:
            return
        targets = self.app_ctx.db.list_targets(pid)
        self.table.setRowCount(len(targets))
        for i, t in enumerate(targets):
            vals = [
                str(t["id"]),
                t["normalized_value"],
                t["target_type"],
                "Yes" if t["is_private"] else "No",
                t["added_at"],
            ]
            for col, val in enumerate(vals):
                self.table.setItem(i, col, QTableWidgetItem(val))

    def _create_project(self) -> None:
        name = self.new_proj_input.text().strip()
        if not name:
            return
        try:
            pid = self.app_ctx.db.create_project(name)
            self.new_proj_input.clear()
            self.reload_projects(select_id=pid)
        except Exception as exc:
            QMessageBox.warning(self, "Project Error", str(exc))

    def _save_auth_flags(self) -> None:
        pid = self.current_project_id()
        if pid is None:
            return
        self.app_ctx.db.update_project_auth(
            pid,
            self.auth_checkbox.isChecked(),
            self.subdomain_checkbox.isChecked(),
        )

    def _add_target(self) -> None:
        pid = self.current_project_id()
        raw = self.target_input.text().strip()
        if pid is None or not raw:
            return
        try:
            norm = normalize_target(raw)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Target", str(exc))
            return
        self.app_ctx.db.add_target(pid, norm.raw, norm.value, norm.target_type, norm.is_private)
        self.target_input.clear()
        self.reload_targets()

    def _delete_target(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        tid = int(self.table.item(row, 0).text())
        self.app_ctx.db.delete_target(tid)
        self.reload_targets()

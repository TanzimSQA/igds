"""Scan Center running authorized discovery modules asynchronously in background workers."""
from __future__ import annotations

import threading
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.application import IGDSApplication, SCAN_MODULES


class ScanCenterWidget(QWidget):
    log_signal = Signal(str)
    finished_signal = Signal(str)

    def __init__(self, app_ctx: IGDSApplication, get_project_id, on_scan_finished=None) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self.get_project_id = get_project_id
        self.on_scan_finished = on_scan_finished
        self._cancel_event = threading.Event()
        self.log_signal.connect(self._append_log)
        self.finished_signal.connect(self._on_done)
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        title = QLabel("Scan Center")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Target:"))
        self.target_combo = QComboBox()
        self.target_combo.setMinimumWidth(240)
        row1.addWidget(self.target_combo)

        row1.addWidget(QLabel("Mode:"))
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("Passive (Default / Safe)", "passive")
        self.mode_combo.addItem("Active (Requires Auth Confirm)", "active")
        row1.addWidget(self.mode_combo)

        row1.addWidget(QLabel("Environment:"))
        self.env_combo = QComboBox()
        row1.addWidget(self.env_combo)
        layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Discovery Module:"))
        self.module_combo = QComboBox()
        for m in SCAN_MODULES:
            self.module_combo.addItem(m["label"], m)
        self.module_combo.currentIndexChanged.connect(self._load_module_tools)
        row2.addWidget(self.module_combo, 1)
        layout.addLayout(row2)

        layout.addWidget(QLabel("Tools in selected module (check/uncheck individual tools):"))
        self.tools_list = QListWidget()
        self.tools_list.setMaximumHeight(160)
        layout.addWidget(self.tools_list)

        btn_row = QHBoxLayout()
        self.btn_start = QPushButton("Start Discovery")
        self.btn_start.clicked.connect(self._start_scan)
        btn_row.addWidget(self.btn_start)

        self.btn_stop = QPushButton("Emergency Stop")
        self.btn_stop.setObjectName("DangerBtn")
        self.btn_stop.clicked.connect(self._stop_scans)
        btn_row.addWidget(self.btn_stop)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setPlaceholderText("Live scan execution log will appear here...")
        layout.addWidget(self.log_box, 1)

        self.refresh_options()
        self._load_module_tools()

    def refresh_options(self) -> None:
        self.target_combo.clear()
        pid = self.get_project_id()
        if pid is not None:
            for t in self.app_ctx.db.list_targets(pid):
                self.target_combo.addItem(f"{t['normalized_value']} ({t['target_type']})", t["normalized_value"])
        self.env_combo.clear()
        for e in self.app_ctx.env_mgr.environments:
            self.env_combo.addItem(e.label, e.env_id)

    def _load_module_tools(self) -> None:
        mod = self.module_combo.currentData()
        if not mod:
            return
        self.tools_list.clear()
        for tid in mod["tools"]:
            meta = self.app_ctx.registry.get_tool(tid) or {"name": tid}
            has_adapter = self.app_ctx.registry.get_adapter(tid) is not None
            label = f"{meta.get('name', tid)} [{tid}]" + ("" if has_adapter else " (catalog only)")
            item = QListWidgetItem(label)
            item.setData(256, tid)
            item.setCheckState(Qt.CheckState.Checked if has_adapter else Qt.CheckState.Unchecked)
            self.tools_list.addItem(item)

    def _start_scan(self) -> None:
        pid = self.get_project_id()
        target = self.target_combo.currentData()
        if pid is None or not target:
            QMessageBox.warning(self, "No Target", "Add and select an authorized target in Target Management first.")
            return
        mode = self.mode_combo.currentData()
        env_id = self.env_combo.currentData() or self.app_ctx.active_env_id
        mod = self.module_combo.currentData()
        selected_tools = []
        for i in range(self.tools_list.count()):
            it = self.tools_list.item(i)
            if it.checkState() == Qt.CheckState.Checked:
                selected_tools.append(it.data(256))
        if not selected_tools:
            QMessageBox.information(self, "No Tools", "Select at least one tool with an adapter.")
            return

        self._cancel_event.clear()
        self.btn_start.setEnabled(False)
        self.log_signal.emit(f"[START] Module='{mod['label']}' target='{target}' mode='{mode}' env='{env_id}'")

        def _worker() -> None:
            for tid in selected_tools:
                if self._cancel_event.is_set():
                    self.log_signal.emit("[STOP] Scan cancelled by user.")
                    break
                res = self.app_ctx.orchestrator.run_tool_scan(
                    project_id=pid,
                    target=target,
                    tool_id=tid,
                    scan_type=mod["id"],
                    mode=mode,
                    env_id=env_id,
                    timeout=self.app_ctx.config.safety.default_timeout_seconds,
                    max_ipv4_prefix=self.app_ctx.config.safety.max_cidr_prefix_ipv4,
                    allow_restricted=self.app_ctx.config.safety.allow_restricted_tools,
                    cancel_event=self._cancel_event,
                )
                self.log_signal.emit(
                    f"[{res['status'].upper()}] {tid}: +{res.get('inserted', 0)} new, "
                    f"{res.get('duplicates', 0)} dup" + (f" | {res.get('error')}" if res.get("error") else "")
                )
            self.finished_signal.emit("Discovery batch finished.")

        try:
            self.app_ctx.scheduler.submit(f"{pid}:{target}:{mod['id']}", _worker)
        except RuntimeError as exc:
            self.btn_start.setEnabled(True)
            QMessageBox.warning(self, "Scan Already Running", str(exc))

    def _stop_scans(self) -> None:
        self._cancel_event.set()
        killed = self.app_ctx.process_mgr.emergency_stop()
        self.log_signal.emit(f"[EMERGENCY STOP] Signalled cancellation ({killed} active process(es) terminated).")
        self.btn_start.setEnabled(True)

    def _append_log(self, text: str) -> None:
        self.log_box.appendPlainText(text)

    def _on_done(self, msg: str) -> None:
        self.log_box.appendPlainText(f"[DONE] {msg}")
        self.btn_start.setEnabled(True)
        if self.on_scan_finished:
            self.on_scan_finished()

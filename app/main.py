"""IGDS PySide6 desktop GUI entrypoint."""
from __future__ import annotations

import sys
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from app.application import IGDSApplication
from gui.dashboard import DashboardWidget
from gui.reports import ReportsWidget
from gui.results_viewer import ResultsViewerWidget
from gui.scan_center import ScanCenterWidget
from gui.settings import SettingsWidget
from gui.target_manager import TargetManagerWidget
from gui.theme import DARK_QSS
from gui.tool_center import ToolCenterWidget


class IGDSMainWindow(QMainWindow):
    def __init__(self, app_ctx: IGDSApplication) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self.setWindowTitle("Information Gathering & Discovery Suite (IGDS) v1.0")
        self.resize(1280, 780)
        self._nav_buttons: list[QPushButton] = []
        self._build_ui()

    def _build_ui(self) -> None:
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(215)
        sl = QVBoxLayout(sidebar)
        sl.setContentsMargins(10, 12, 10, 12)
        sl.setSpacing(6)

        brand = QLabel("IGDS PLATFORM")
        brand.setObjectName("BrandTitle")
        sl.addWidget(brand)

        sub = QLabel("Cross-Linux & Win11\nAsset Discovery")
        sub.setStyleSheet("color: #64748b; font-size: 11px; padding-left: 4px; margin-bottom: 10px;")
        sl.addWidget(sub)

        self.stack = QStackedWidget()
        self.targets_page = TargetManagerWidget(self.app_ctx, on_project_changed=self._on_project_changed)
        self.dashboard_page = DashboardWidget(self.app_ctx)
        self.tools_page = ToolCenterWidget(self.app_ctx)
        self.scan_page = ScanCenterWidget(
            self.app_ctx,
            get_project_id=self.targets_page.current_project_id,
            on_scan_finished=self._refresh_after_scan,
        )
        self.results_page = ResultsViewerWidget(self.app_ctx, get_project_id=self.targets_page.current_project_id)
        self.reports_page = ReportsWidget(self.app_ctx, get_project_id=self.targets_page.current_project_id)
        self.settings_page = SettingsWidget(self.app_ctx, on_saved=self._on_settings_saved)

        pages = [
            ("Dashboard", self.dashboard_page),
            ("Tool Center", self.tools_page),
            ("Target Manager", self.targets_page),
            ("Scan Center", self.scan_page),
            ("Results Viewer", self.results_page),
            ("Reports", self.reports_page),
            ("Settings", self.settings_page),
        ]
        for idx, (label, widget) in enumerate(pages):
            self.stack.addWidget(widget)
            btn = QPushButton(label)
            btn.setObjectName("NavBtn")
            btn.setProperty("active", "true" if idx == 0 else "false")
            btn.clicked.connect(lambda _=False, i=idx: self._switch_page(i))
            sl.addWidget(btn)
            self._nav_buttons.append(btn)

        sl.addStretch()
        root.addWidget(sidebar)
        root.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        status = QStatusBar()
        status.showMessage("Ready | Safe Passive Mode Default | Authorized Assets Only")
        self.setStatusBar(status)

        # Initial load
        rows = self.tools_page.reload_tools()
        self.dashboard_page.set_tool_cache(rows)
        self.dashboard_page.refresh(self.targets_page.current_project_id())
        self.results_page.refresh()

    def _switch_page(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, b in enumerate(self._nav_buttons):
            b.setProperty("active", "true" if i == idx else "false")
            b.style().unpolish(b)
            b.style().polish(b)
        if idx == 0:
            self.dashboard_page.refresh(self.targets_page.current_project_id())
        elif idx == 3:
            self.scan_page.refresh_options()
        elif idx == 4:
            self.results_page.refresh()

    def _on_project_changed(self, pid: int) -> None:
        if hasattr(self, "dashboard_page"):
            self.dashboard_page.refresh(pid)
        if hasattr(self, "scan_page"):
            self.scan_page.refresh_options()
        if hasattr(self, "results_page"):
            self.results_page.refresh()

    def _refresh_after_scan(self) -> None:
        pid = self.targets_page.current_project_id()
        self.dashboard_page.refresh(pid)
        self.results_page.refresh()

    def _on_settings_saved(self) -> None:
        rows = self.tools_page.reload_tools()
        self.dashboard_page.set_tool_cache(rows)
        self.scan_page.refresh_options()
        self.dashboard_page.refresh(self.targets_page.current_project_id())

    def closeEvent(self, event) -> None:  # noqa: N802
        self.app_ctx.shutdown()
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    app.setStyleSheet(DARK_QSS)
    ctx = IGDSApplication()
    win = IGDSMainWindow(ctx)
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

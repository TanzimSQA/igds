"""Report Center exporting HTML, JSON, CSV, and PDF reports."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.application import IGDSApplication
from app.config import REPORTS_DIR


class ReportsWidget(QWidget):
    def __init__(self, app_ctx: IGDSApplication, get_project_id) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self.get_project_id = get_project_id
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        title = QLabel("Report Center")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        desc = QLabel(
            "Export authorized discovery results with executive summary, scope status, methodology, "
            "observed/inferred confidence markers, and error logs."
        )
        desc.setWordWrap(True)
        layout.addWidget(desc)

        btn_row = QHBoxLayout()
        for label, fmt in [("Export HTML", "html"), ("Export JSON", "json"), ("Export CSV", "csv"), ("Export PDF", "pdf")]:
            b = QPushButton(label)
            b.clicked.connect(lambda _=False, f=fmt: self._export(f))
            btn_row.addWidget(b)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setPlaceholderText("Exported report paths will appear here...")
        layout.addWidget(self.log, 1)

    def _export(self, fmt: str) -> None:
        pid = self.get_project_id()
        if pid is None:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_file = str(REPORTS_DIR / f"igds_report_{pid}_{stamp}.{fmt}")
        out_path, _ = QFileDialog.getSaveFileName(self, f"Save {fmt.upper()} Report", default_file, f"{fmt.upper()} (*.{fmt})")
        if not out_path:
            return
        try:
            if fmt == "html":
                p = self.app_ctx.report_gen.export_html(pid, out_path)
            elif fmt == "json":
                p = self.app_ctx.report_gen.export_json(pid, out_path)
            elif fmt == "csv":
                p = self.app_ctx.report_gen.export_csv(pid, out_path)
            else:
                p = self.app_ctx.report_gen.export_pdf(pid, out_path)
            self.log.appendPlainText(f"[OK] Exported {fmt.upper()}: {Path(p)}")
        except Exception as exc:
            QMessageBox.critical(self, "Export Error", str(exc))

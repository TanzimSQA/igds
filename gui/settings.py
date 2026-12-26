"""Settings view for safety controls, WSL/SSH environment, and DB backup/restore."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from app.application import IGDSApplication


class SettingsWidget(QWidget):
    def __init__(self, app_ctx: IGDSApplication, on_saved=None) -> None:
        super().__init__()
        self.app_ctx = app_ctx
        self.on_saved = on_saved
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        title = QLabel("Settings, Environments & Backup")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        form = QFormLayout()
        cfg = self.app_ctx.config

        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(10, 1800)
        self.timeout_spin.setValue(cfg.safety.default_timeout_seconds)
        form.addRow("Default Scan Timeout (seconds):", self.timeout_spin)

        self.cidr_spin = QSpinBox()
        self.cidr_spin.setRange(16, 32)
        self.cidr_spin.setValue(cfg.safety.max_cidr_prefix_ipv4)
        form.addRow("Minimum IPv4 CIDR Prefix (max size):", self.cidr_spin)

        self.workers_spin = QSpinBox()
        self.workers_spin.setRange(1, 6)
        self.workers_spin.setValue(cfg.safety.max_concurrent_scans)
        form.addRow("Max Concurrent Scans:", self.workers_spin)

        self.ssh_enabled = QCheckBox("Enable explicitly configured authorized Linux SSH environment")
        self.ssh_enabled.setChecked(cfg.ssh_profile.enabled)
        form.addRow("SSH Integration:", self.ssh_enabled)

        self.ssh_host = QLineEdit(cfg.ssh_profile.host)
        self.ssh_user = QLineEdit(cfg.ssh_profile.username)
        self.ssh_port = QSpinBox()
        self.ssh_port.setRange(1, 65535)
        self.ssh_port.setValue(cfg.ssh_profile.port)
        self.ssh_key = QLineEdit(cfg.ssh_profile.key_path)
        form.addRow("SSH Host:", self.ssh_host)
        form.addRow("SSH Username:", self.ssh_user)
        form.addRow("SSH Port:", self.ssh_port)
        form.addRow("SSH Key Path:", self.ssh_key)

        layout.addLayout(form)

        btn_row = QHBoxLayout()
        btn_save = QPushButton("Save Settings")
        btn_save.clicked.connect(self._save)
        btn_row.addWidget(btn_save)

        btn_backup = QPushButton("Backup Database")
        btn_backup.setObjectName("SecondaryBtn")
        btn_backup.clicked.connect(self._backup_db)
        btn_row.addWidget(btn_backup)

        btn_restore = QPushButton("Restore Database")
        btn_restore.setObjectName("SecondaryBtn")
        btn_restore.clicked.connect(self._restore_db)
        btn_row.addWidget(btn_restore)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        env_info = "\n".join(
            f"- {e.label} ({e.kind}, distro={e.distro})" for e in self.app_ctx.env_mgr.environments
        )
        wsl_note = self.app_ctx.env_mgr.wsl_status.error or ("Installed" if self.app_ctx.env_mgr.wsl_status.installed else "Not detected")
        info_lbl = QLabel(f"Detected Environments:\n{env_info}\n\nWSL Status: {wsl_note[:240]}")
        info_lbl.setWordWrap(True)
        info_lbl.setStyleSheet("color: #94a3b8; margin-top: 8px;")
        layout.addWidget(info_lbl)
        layout.addStretch()

    def _save(self) -> None:
        cfg = self.app_ctx.config
        cfg.safety.default_timeout_seconds = self.timeout_spin.value()
        cfg.safety.max_cidr_prefix_ipv4 = self.cidr_spin.value()
        cfg.safety.max_concurrent_scans = self.workers_spin.value()
        cfg.ssh_profile.enabled = self.ssh_enabled.isChecked()
        cfg.ssh_profile.host = self.ssh_host.text().strip()
        cfg.ssh_profile.username = self.ssh_user.text().strip()
        cfg.ssh_profile.port = self.ssh_port.value()
        cfg.ssh_profile.key_path = self.ssh_key.text().strip()
        self.app_ctx.save_settings()
        if self.on_saved:
            self.on_saved()
        QMessageBox.information(self, "Saved", "Configuration saved and environments refreshed.")

    def _backup_db(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Backup SQLite Database", "igds_backup.sqlite", "SQLite (*.sqlite)")
        if not path:
            return
        try:
            dest = self.app_ctx.db.backup_to(path)
            QMessageBox.information(self, "Backup Complete", f"Database backed up to:\n{dest}")
        except Exception as exc:
            QMessageBox.critical(self, "Backup Failed", str(exc))

    def _restore_db(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Restore SQLite Database", "", "SQLite (*.sqlite)")
        if not path:
            return
        try:
            self.app_ctx.db.restore_from(path)
            QMessageBox.information(self, "Restore Complete", "Database restored successfully.")
        except Exception as exc:
            QMessageBox.critical(self, "Restore Failed", str(exc))

"""Dark cybersecurity stylesheet for IGDS PySide6 interface."""

DARK_QSS = """
QWidget {
    background-color: #0b1120;
    color: #e2e8f0;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}
QMainWindow, QDialog {
    background-color: #0b1120;
}
#Sidebar {
    background-color: #0f172a;
    border-right: 1px solid #1e293b;
}
#BrandTitle {
    color: #38bdf8;
    font-size: 16px;
    font-weight: bold;
    padding: 8px 4px;
}
QPushButton#NavBtn {
    text-align: left;
    padding: 10px 14px;
    border: none;
    border-radius: 6px;
    color: #cbd5e1;
    background-color: transparent;
}
QPushButton#NavBtn:hover {
    background-color: #1e293b;
    color: #38bdf8;
}
QPushButton#NavBtn[active="true"] {
    background-color: #172554;
    color: #38bdf8;
    font-weight: bold;
    border-left: 3px solid #38bdf8;
}
QPushButton {
    background-color: #1d4ed8;
    color: #f8fafc;
    border: none;
    border-radius: 6px;
    padding: 7px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #2563eb;
}
QPushButton#DangerBtn {
    background-color: #b91c1c;
}
QPushButton#DangerBtn:hover {
    background-color: #dc2626;
}
QPushButton#SecondaryBtn {
    background-color: #1e293b;
    border: 1px solid #334155;
    color: #e2e8f0;
}
QPushButton#SecondaryBtn:hover {
    background-color: #334155;
}
QFrame#Card {
    background-color: #111827;
    border: 1px solid #1e293b;
    border-radius: 8px;
}
QLabel#KpiValue {
    color: #22d3ee;
    font-size: 24px;
    font-weight: bold;
}
QLabel#KpiLabel {
    color: #94a3b8;
    font-size: 12px;
}
QLabel#SectionTitle {
    color: #38bdf8;
    font-size: 18px;
    font-weight: bold;
}
QLineEdit, QComboBox, QTextEdit, QPlainTextEdit, QSpinBox {
    background-color: #0f172a;
    border: 1px solid #334155;
    border-radius: 5px;
    padding: 6px 8px;
    color: #f1f5f9;
}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus, QPlainTextEdit:focus {
    border: 1px solid #38bdf8;
}
QTableWidget {
    background-color: #0f172a;
    border: 1px solid #1e293b;
    gridline-color: #1e293b;
    selection-background-color: #1e3a8a;
    color: #e2e8f0;
}
QHeaderView::section {
    background-color: #111827;
    color: #93c5fd;
    padding: 7px;
    border: 1px solid #1e293b;
    font-weight: bold;
}
QListWidget {
    background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 6px;
}
QStatusBar {
    background-color: #0f172a;
    color: #94a3b8;
    border-top: 1px solid #1e293b;
}
"""

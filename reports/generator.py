"""Professional report generator supporting HTML (XSS-safe), JSON, CSV, and PDF."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from core.correlation import correlate_findings
from database.db import Database

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>IGDS Report - {{ project.name }}</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
  h1, h2, h3 { color: #38bdf8; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 18px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
  .kpi { background: #0f172a; padding: 12px; border-radius: 6px; border: 1px solid #334155; }
  .kpi .num { font-size: 24px; font-weight: bold; color: #22d3ee; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }
  th, td { border: 1px solid #334155; padding: 8px; text-align: left; vertical-align: top; }
  th { background: #0f172a; color: #93c5fd; }
  .badge { padding: 2px 8px; border-radius: 10px; font-size: 11px; background: #334155; }
  .auth { color: #4ade80; }
  .unauth { color: #f87171; }
  .muted { color: #94a3b8; font-size: 12px; }
</style>
</head>
<body>
  <h1>Information Gathering &amp; Discovery Suite (IGDS)</h1>
  <div class="card">
    <h2>Assessment Overview</h2>
    <p><strong>Project:</strong> {{ project.name }}</p>
    <p><strong>Generated:</strong> {{ generated_at }}</p>
    <p><strong>Authorization Status:</strong>
      {% if project.authorization_confirmed %}
        <span class="auth">Confirmed Authorized</span>
      {% else %}
        <span class="unauth">Not Confirmed (Passive Only)</span>
      {% endif %}
    </p>
    <p><strong>Scope Allowlist:</strong> {{ targets | map(attribute='normalized_value') | join(', ') or 'None configured' }}</p>
    <p class="muted">Methodology: Staged, scope-enforced defensive reconnaissance. Findings distinguish observed facts from inferred or unverified results.</p>
  </div>

  <div class="card">
    <h2>Executive Summary</h2>
    <div class="grid">
      <div class="kpi"><div class="num">{{ stats.hosts }}</div><div>Hosts</div></div>
      <div class="kpi"><div class="num">{{ stats.ips }}</div><div>IP Addresses</div></div>
      <div class="kpi"><div class="num">{{ stats.domains }}</div><div>Domains/Subdomains</div></div>
      <div class="kpi"><div class="num">{{ stats.services }}</div><div>Open Services</div></div>
      <div class="kpi"><div class="num">{{ stats.dns_records }}</div><div>DNS Records</div></div>
      <div class="kpi"><div class="num">{{ stats.technologies }}</div><div>Technologies</div></div>
      <div class="kpi"><div class="num">{{ stats.ssl_findings }}</div><div>SSL/TLS</div></div>
      <div class="kpi"><div class="num">{{ stats.completed_scans }}</div><div>Completed Scans</div></div>
    </div>
  </div>

  <div class="card">
    <h2>Findings ({{ findings | length }})</h2>
    <table>
      <thead>
        <tr>
          <th>Type</th><th>Value</th><th>Target</th><th>Source Tool</th><th>Confidence</th><th>Scope</th><th>Timestamp</th>
        </tr>
      </thead>
      <tbody>
        {% for f in findings %}
        <tr>
          <td><span class="badge">{{ f.finding_type }}</span></td>
          <td>{{ f.value }}</td>
          <td>{{ f.target }}</td>
          <td>{{ f.source_tool }}</td>
          <td>{{ f.confidence }}</td>
          <td>{{ f.scope_status }}</td>
          <td class="muted">{{ f.timestamp }}</td>
        </tr>
        {% else %}
        <tr><td colspan="7" class="muted">No findings recorded for this project.</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Scan History &amp; Limitations ({{ scans | length }})</h2>
    <table>
      <thead>
        <tr>
          <th>Tool</th><th>Target</th><th>Mode</th><th>Environment</th><th>Status</th><th>Findings</th><th>Error / Notes</th>
        </tr>
      </thead>
      <tbody>
        {% for s in scans %}
        <tr>
          <td>{{ s.tool_id }}</td>
          <td>{{ s.target }}</td>
          <td>{{ s.mode }}</td>
          <td>{{ s.environment }}</td>
          <td>{{ s.status }}</td>
          <td>{{ s.findings_count }}</td>
          <td class="muted">{{ s.error }}</td>
        </tr>
        {% else %}
        <tr><td colspan="7" class="muted">No scans executed yet.</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</body>
</html>
"""


class ReportGenerator:
    """Exports project findings, scope, methodology, and errors to HTML/JSON/CSV/PDF."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._jinja = Environment(autoescape=select_autoescape(["html", "xml"]))

    def _collect(self, project_id: int) -> dict[str, Any]:
        project = self.db.get_project(project_id)
        if not project:
            raise ValueError(f"Project ID {project_id} not found.")
        targets = self.db.list_targets(project_id)
        findings = self.db.list_findings(project_id=project_id, limit=5000)
        scans = self.db.list_scans(project_id=project_id, limit=500)
        stats = self.db.get_dashboard_stats(project_id)
        corr = correlate_findings(findings)
        return {
            "project": project,
            "targets": targets,
            "findings": findings,
            "scans": scans,
            "stats": stats,
            "correlation": corr,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "methodology": "Staged, scope-enforced defensive reconnaissance. Passive collection default; active scans require explicit authorization.",
        }

    def export_json(self, project_id: int, out_path: str | Path) -> Path:
        data = self._collect(project_id)
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        return dest

    def export_csv(self, project_id: int, out_path: str | Path) -> Path:
        data = self._collect(project_id)
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["finding_type", "value", "target", "source_tool", "scan_type", "confidence", "scope_status", "timestamp"])
            for f in data["findings"]:
                writer.writerow([
                    f.get("finding_type", ""),
                    f.get("value", ""),
                    f.get("target", ""),
                    f.get("source_tool", ""),
                    f.get("scan_type", ""),
                    f.get("confidence", ""),
                    f.get("scope_status", ""),
                    f.get("timestamp", ""),
                ])
        return dest

    def export_html(self, project_id: int, out_path: str | Path) -> Path:
        data = self._collect(project_id)
        tpl = self._jinja.from_string(_HTML_TEMPLATE)
        html = tpl.render(**data)
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(html, encoding="utf-8")
        return dest

    def export_pdf(self, project_id: int, out_path: str | Path) -> Path:
        data = self._collect(project_id)
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        doc = SimpleDocTemplate(str(dest), pagesize=letter, title=f"IGDS Report - {data['project']['name']}")
        styles = getSampleStyleSheet()
        story: list[Any] = [
            Paragraph("Information Gathering & Discovery Suite (IGDS)", styles["Title"]),
            Spacer(1, 8),
            Paragraph(f"<b>Project:</b> {data['project']['name']}", styles["Normal"]),
            Paragraph(f"<b>Generated:</b> {data['generated_at']}", styles["Normal"]),
            Paragraph(
                f"<b>Authorization:</b> {'Confirmed Authorized' if data['project']['authorization_confirmed'] else 'Not Confirmed (Passive Only)'}",
                styles["Normal"],
            ),
            Paragraph(
                f"<b>Scope Allowlist:</b> {', '.join(t['normalized_value'] for t in data['targets']) or 'None'}",
                styles["Normal"],
            ),
            Spacer(1, 12),
            Paragraph("Executive Summary", styles["Heading2"]),
        ]

        s = data["stats"]
        kpi_table = Table(
            [
                ["Hosts", "IPs", "Domains", "Services", "DNS", "Tech", "SSL/TLS", "Scans"],
                [str(s["hosts"]), str(s["ips"]), str(s["domains"]), str(s["services"]),
                 str(s["dns_records"]), str(s["technologies"]), str(s["ssl_findings"]), str(s["completed_scans"])],
            ]
        )
        kpi_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ]))
        story.append(kpi_table)
        story.append(Spacer(1, 14))
        story.append(Paragraph(f"Discovered Findings ({len(data['findings'])})", styles["Heading2"]))

        rows = [["Type", "Value", "Target", "Tool", "Confidence"]]
        for f in data["findings"][:200]:
            rows.append([
                str(f.get("finding_type", "")),
                str(f.get("value", ""))[:55],
                str(f.get("target", ""))[:28],
                str(f.get("source_tool", "")),
                str(f.get("confidence", "")),
            ])
        if len(rows) == 1:
            rows.append(["-", "No findings recorded.", "-", "-", "-"])
        f_table = Table(rows, colWidths=[75, 200, 110, 75, 65])
        f_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
        ]))
        story.append(f_table)
        doc.build(story)
        return dest

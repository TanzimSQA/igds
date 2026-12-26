"""Command-line interface for IGDS (environment check, catalog status, safe scans, reports)."""
from __future__ import annotations

import argparse
import json

from app.application import IGDSApplication


def main() -> int:
    parser = argparse.ArgumentParser(description="Information Gathering & Discovery Suite (IGDS) CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("env", help="Show detected execution environments (Windows, Linux, WSL2, SSH)")
    sub.add_parser("tools", help="Show catalogued tool count and installed/missing summary")
    p_rep = sub.add_parser("report", help="Export project report")
    p_rep.add_argument("--project-id", type=int, default=1)
    p_rep.add_argument("--format", choices=["html", "json", "csv", "pdf"], default="json")
    p_rep.add_argument("--output", required=True)

    args = parser.parse_args()
    app = IGDSApplication()
    try:
        if args.command == "env":
            out = [
                {"env_id": e.env_id, "label": e.label, "kind": e.kind, "available": e.available, "distro": e.distro}
                for e in app.env_mgr.environments
            ]
            print(json.dumps(out, indent=2))
        elif args.command == "tools":
            rows = app.registry.detect_all_status(app.env_mgr, app.active_env_id)
            installed = sum(1 for r in rows if r["installed"])
            missing = len(rows) - installed
            print(json.dumps({
                "environment": app.active_env_id,
                "total_catalogued": len(rows),
                "installed": installed,
                "missing": missing,
                "with_adapters": sum(1 for r in rows if r["has_adapter"]),
            }, indent=2))
        elif args.command == "report":
            fmt = args.format
            if fmt == "json":
                path = app.report_gen.export_json(args.project_id, args.output)
            elif fmt == "csv":
                path = app.report_gen.export_csv(args.project_id, args.output)
            elif fmt == "html":
                path = app.report_gen.export_html(args.project_id, args.output)
            else:
                path = app.report_gen.export_pdf(args.project_id, args.output)
            print(f"Exported report: {path}")
        return 0
    finally:
        app.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())

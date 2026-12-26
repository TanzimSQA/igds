"""Cross-tool finding correlation helper."""
from __future__ import annotations

from collections import defaultdict
from typing import Any


def correlate_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Group findings by target and summarize multi-source observations."""
    by_target: dict[str, dict[str, Any]] = {}
    type_counts: dict[str, int] = defaultdict(int)
    tool_counts: dict[str, int] = defaultdict(int)

    for f in findings:
        target = str(f.get("target", "unknown"))
        ftype = str(f.get("finding_type", "unknown"))
        tool = str(f.get("source_tool", "unknown"))
        type_counts[ftype] += 1
        tool_counts[tool] += 1

        entry = by_target.setdefault(
            target,
            {
                "target": target,
                "finding_count": 0,
                "tools": set(),
                "types": set(),
                "values": [],
            },
        )
        entry["finding_count"] += 1
        entry["tools"].add(tool)
        entry["types"].add(ftype)
        entry["values"].append((ftype, f.get("value", "")))

    summary_targets = []
    for data in sorted(by_target.values(), key=lambda x: x["finding_count"], reverse=True):
        summary_targets.append(
            {
                "target": data["target"],
                "finding_count": data["finding_count"],
                "tools": sorted(data["tools"]),
                "types": sorted(data["types"]),
            }
        )

    return {
        "targets": summary_targets,
        "by_type": dict(sorted(type_counts.items())),
        "by_tool": dict(sorted(tool_counts.items())),
        "total_findings": len(findings),
    }

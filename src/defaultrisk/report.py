"""Format findings as console text, JSON, or SARIF v2.1.0."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from defaultrisk.rules import Finding, SEVERITY_ORDER

_SEVERITY_COLOURS = {
    "critical": "\033[91m",  # red
    "high": "\033[93m",      # yellow
    "medium": "\033[33m",    # dark yellow
    "low": "\033[36m",       # cyan
    "info": "\033[37m",      # grey
}
_RESET = "\033[0m"


def render_console(findings: list[Finding], use_colour: bool | None = None) -> str:
    if use_colour is None:
        use_colour = sys.stdout.isatty()

    if not findings:
        return "No risky defaults detected."

    lines: list[str] = []
    lines.append(f"Found {len(findings)} risky default(s):\n")

    for i, f in enumerate(findings, 1):
        sev = f.severity.upper()
        if use_colour:
            col = _SEVERITY_COLOURS.get(f.severity, "")
            sev_display = f"{col}{sev}{_RESET}"
        else:
            sev_display = sev

        lines.append(f"  [{sev_display}] {f.rule_id}: {f.title}")
        lines.append(f"    Resource : {f.resource_address}")
        lines.append(f"    Default  : {f.default_value}")
        lines.append(f"    Risk     : {f.risk}")
        lines.append(f"    Fix      :")
        for fix_line in f.remediation.splitlines():
            lines.append(f"      {fix_line}")
        lines.append("")

    summary = _summary_counts(findings)
    lines.append(summary)
    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    payload = {
        "total": len(findings),
        "summary": _counts_dict(findings),
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def render_sarif(findings: list[Finding]) -> str:
    """Produce a SARIF v2.1.0 document suitable for GitHub code scanning."""
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {
                    "level": _sarif_level(f.severity),
                },
                "helpUri": f"https://github.com/sidshas03/defaultrisk/blob/main/docs/rules.md#{f.rule_id.lower()}",
            }

        results.append({
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            "message": {
                "text": f"{f.title}\n\nDefault: {f.default_value}\nRisk: {f.risk}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": "terraform.plan.json",
                        },
                    },
                    "logicalLocations": [
                        {
                            "name": f.resource_address,
                            "kind": "resource",
                        }
                    ],
                }
            ],
            "properties": {
                "remediation": f.remediation,
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "defaultrisk",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/sidshas03/defaultrisk",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def write_output(content: str, path: str | None) -> None:
    if path:
        Path(path).write_text(content, encoding="utf-8")
    else:
        print(content)


def _sarif_level(severity: str) -> str:
    mapping = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    return mapping.get(severity, "warning")


def _counts_dict(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _summary_counts(findings: list[Finding]) -> str:
    counts = _counts_dict(findings)
    parts = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in counts:
            parts.append(f"{counts[sev]} {sev}")
    return "Summary: " + ", ".join(parts)

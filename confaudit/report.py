"""Render findings as text, JSON, Markdown, or SARIF.

SARIF 2.1.0 is included so the auditor can drop results straight into GitHub
code scanning (upload the file with github/codeql-action/upload-sarif).
"""

from __future__ import annotations

import json
from collections import Counter

from confaudit.models import Finding, Severity


def summary_counts(findings: list[Finding]) -> Counter:
    return Counter(f.severity for f in findings)


def _summary_line(findings: list[Finding]) -> str:
    counts = summary_counts(findings)
    parts = [
        f"{counts[s]} {s}"
        for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
        if counts[s]
    ]
    return ", ".join(parts) if parts else "no findings"


def to_text(findings: list[Finding]) -> str:
    if not findings:
        return "PASS - no findings.\n"
    lines: list[str] = []
    for f in findings:
        lines.append(f"[{f.severity}] {f.rule_id}  {f.title}")
        lines.append(f"    {f.location}  ({f.resource.kind} {f.resource.name})")
        lines.append(f"    {f.message}")
        if f.remediation:
            lines.append(f"    fix: {f.remediation}")
        lines.append("")
    lines.append(f"Summary: {_summary_line(findings)} across {len(findings)} finding(s).")
    return "\n".join(lines) + "\n"


def to_json(findings: list[Finding]) -> str:
    payload = {
        "summary": {
            str(s): summary_counts(findings)[s]
            for s in Severity
            if summary_counts(findings)[s]
        },
        "total": len(findings),
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": str(f.severity),
                "category": f.category,
                "message": f.message,
                "remediation": f.remediation,
                "file": f.resource.file,
                "line": f.resource.line,
                "resource_kind": f.resource.kind,
                "resource_name": f.resource.name,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2)


def to_markdown(findings: list[Finding]) -> str:
    lines = ["# Compliance Audit Report", ""]
    lines.append(f"**Result:** {_summary_line(findings)} ({len(findings)} finding(s))")
    lines.append("")
    if not findings:
        lines.append("No findings. All audited resources passed.")
        return "\n".join(lines) + "\n"
    lines.append("| Severity | Rule | Location | Resource | Message |")
    lines.append("|---|---|---|---|---|")
    for f in findings:
        msg = f.message.replace("|", "\\|")
        lines.append(
            f"| {f.severity} | `{f.rule_id}` | `{f.location}` | "
            f"{f.resource.kind} {f.resource.name} | {msg} |"
        )
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_sarif(findings: list[Finding]) -> str:
    rules_seen: dict[str, dict] = {}
    results = []
    for f in findings:
        rules_seen.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
            },
        )
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.resource.file},
                            "region": {"startLine": max(f.resource.line, 1)},
                        }
                    }
                ],
            }
        )
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "config-auditor",
                        "informationUri": "https://github.com/beepingtheboops/config-auditor",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


RENDERERS = {
    "text": to_text,
    "json": to_json,
    "markdown": to_markdown,
    "sarif": to_sarif,
}

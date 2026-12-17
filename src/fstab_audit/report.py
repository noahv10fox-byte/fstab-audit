"""Human-readable and JSON reports for fstab-audit."""

from __future__ import annotations

from typing import Any

from .core import AuditResult, Finding


def _severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
    return {
        "high": sum(1 for finding in findings if finding.severity == "high"),
        "medium": sum(1 for finding in findings if finding.severity == "medium"),
        "low": sum(1 for finding in findings if finding.severity == "low"),
    }


def render_text(result: AuditResult) -> str:
    lines = [
        f"target: {result.target}",
        f"entries: {len(result.entries)}",
        f"findings: {len(result.findings)}",
    ]
    for finding in result.findings:
        lines.append(
            f"  [{finding.severity}] {result.target}:{finding.line} "
            f"{finding.code}: {finding.message}"
        )
    return "\n".join(lines)


def report_to_dict(result: AuditResult) -> dict[str, Any]:
    return {
        "target": result.target,
        "entries": [
            {
                "line": entry.line,
                "spec": entry.spec,
                "mountpoint": entry.mountpoint,
                "fstype": entry.fstype,
                "options": list(entry.options),
                "dump": entry.dump,
                "passno": entry.passno,
            }
            for entry in result.entries
        ],
        "summary": {
            "entries": len(result.entries),
            "findings": len(result.findings),
            **_severity_counts(result.findings),
        },
        "findings": [
            {
                "line": finding.line,
                "severity": finding.severity,
                "code": finding.code,
                "message": finding.message,
            }
            for finding in result.findings
        ],
    }

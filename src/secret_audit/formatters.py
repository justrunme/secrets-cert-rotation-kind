"""Output formatters for scan reports."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from secret_audit.models import (
    RULE_DESCRIPTIONS,
    SEVERITY_ORDER,
    Finding,
    ScanReport,
)


SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
TOOL_NAME = "k8s-secret-audit"
TOOL_VERSION = "0.1.0"

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def format_table(report: ScanReport) -> str:
    headers = (
        "SEVERITY",
        "RULE",
        "NAMESPACE",
        "KIND",
        "NAME",
        "SECRET",
        "MESSAGE",
    )
    rows: List[List[str]] = []
    for finding in report.findings:
        rows.append(
            [
                finding.severity,
                finding.rule_id,
                finding.namespace,
                finding.resource_kind,
                finding.resource_name,
                finding.secret_name,
                finding.message,
            ]
        )
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    # Keep the message column readable without forcing a huge pad on empty scans.
    widths[-1] = min(widths[-1], 96)

    def render(row: List[str]) -> str:
        cells = []
        for index, cell in enumerate(row):
            if index == len(row) - 1:
                cells.append(cell)
            else:
                cells.append(cell.ljust(widths[index]))
        return "  ".join(cells).rstrip()

    lines = [
        f"k8s-secret-audit scan at {report.scanned_at}",
        f"namespaces: {', '.join(report.namespaces) if report.namespaces else '-'}",
        "",
        render(list(headers)),
        render(["-" * widths[i] if i < len(headers) - 1 else "-" * min(7, widths[i]) for i in range(len(headers))]),
    ]
    if rows:
        for row in rows:
            lines.append(render(row))
    else:
        lines.append("(no findings)")
    counts = {level: 0 for level in SEVERITY_ORDER}
    for finding in report.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    lines.extend(
        [
            "",
            "summary: "
            + " ".join(f"{level}={counts[level]}" for level in SEVERITY_ORDER)
            + f" total={len(report.findings)}",
        ]
    )
    return "\n".join(lines) + "\n"


def format_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"


def format_sarif(report: ScanReport) -> str:
    rules = []
    for rule_id, description in RULE_DESCRIPTIONS.items():
        rules.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": description},
                "fullDescription": {"text": description},
                "defaultConfiguration": {
                    "level": SARIF_LEVEL.get(_default_severity(rule_id), "warning")
                },
                "helpUri": "https://kubernetes.io/docs/concepts/configuration/secret/",
            }
        )
    results = [_sarif_result(finding) for finding in report.findings]
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://kubernetes.io/docs/concepts/configuration/secret/",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.scanned_at,
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _default_severity(rule_id: str) -> str:
    from secret_audit.models import RULE_SEVERITY

    return RULE_SEVERITY.get(rule_id, "medium")


def _sarif_result(finding: Finding) -> Dict[str, Any]:
    location_name = (
        f"{finding.namespace}/{finding.resource_kind}/{finding.resource_name}"
    )
    return {
        "ruleId": finding.rule_id,
        "level": SARIF_LEVEL.get(finding.severity, "warning"),
        "message": {"text": finding.message},
        "logicalLocations": [
            {
                "name": finding.resource_name,
                "fullyQualifiedName": location_name,
                "kind": finding.resource_kind.lower(),
            }
        ],
        "properties": {
            "severity": finding.severity,
            "namespace": finding.namespace,
            "secret_name": finding.secret_name,
            "remediation": finding.remediation,
            "details": finding.details,
        },
    }

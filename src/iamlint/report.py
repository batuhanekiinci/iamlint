"""Render findings as text, JSON, Markdown or SARIF 2.1.0."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence

from . import __version__
from .models import Finding, Severity
from .rules import CATALOG

_SARIF_LEVEL = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}
# GitHub code scanning derives its severity label from this numeric property.
_SECURITY_SEVERITY = {
    Severity.LOW: "3.0",
    Severity.MEDIUM: "5.5",
    Severity.HIGH: "8.0",
    Severity.CRITICAL: "9.5",
}


def _safe(text: str) -> str:
    """Policy values are untrusted: never send their control characters to a terminal."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _summary(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No findings."
    counts = [
        f"{n} {severity.name.lower()}"
        for severity in sorted(Severity, reverse=True)
        if (n := sum(f.severity == severity for f in findings))
    ]
    return f"{len(findings)} finding(s): {', '.join(counts)}"


def to_text(findings: Sequence[Finding]) -> str:
    blocks = []
    for f in findings:
        where = f"{f.source}:{f.line}" + (f" (Sid {f.sid})" if f.sid else "")
        blocks.append(
            f"{f.severity.name:<8} {f.rule_id:<8} {f.title}\n"
            f"         {_safe(where)}\n"
            f"         {_safe(f.message)}\n"
            f"         Fix: {f.remediation}"
        )
    return "\n\n".join([*blocks, _summary(findings)])


def to_json(findings: Sequence[Finding]) -> str:
    payload = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity.name.lower(),
            "title": f.title,
            "message": f.message,
            "remediation": f.remediation,
            "file": f.source,
            "line": f.line,
            "statement_index": f.statement_index,
            "sid": f.sid,
        }
        for f in findings
    ]
    return json.dumps({"findings": payload}, indent=2)


def to_markdown(findings: Sequence[Finding]) -> str:
    def cell(text: str) -> str:
        return _safe(text.replace("\n", " ")).replace("|", "\\|")

    lines = ["## iamlint report", "", _summary(findings)]
    if findings:
        lines += ["", "| Severity | Rule | Location | Detail |", "| --- | --- | --- | --- |"]
        lines += [
            f"| {f.severity.name.title()} | {f.rule_id} | `{cell(f.source)}:{f.line}` "
            f"| {cell(f.message)} |"
            for f in findings
        ]
    return "\n".join(lines)


def to_sarif(findings: Sequence[Finding]) -> str:
    worst: dict[str, Severity] = {}
    for f in findings:
        worst[f.rule_id] = max(f.severity, worst.get(f.rule_id, f.severity))
    rules = [
        {
            "id": rule_id,
            "shortDescription": {"text": CATALOG[rule_id].title},
            "help": {"text": CATALOG[rule_id].remediation},
            "properties": {
                "security-severity": _SECURITY_SEVERITY[severity],
                "tags": ["security", "aws", "iam"],
            },
        }
        for rule_id, severity in sorted(worst.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message} Fix: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.source.replace("\\", "/")},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "iamlint", "version": __version__, "rules": rules}},
                    "results": results,
                }
            ],
        },
        indent=2,
    )


FORMATS: dict[str, Callable[[Sequence[Finding]], str]] = {
    "text": to_text,
    "json": to_json,
    "markdown": to_markdown,
    "sarif": to_sarif,
}

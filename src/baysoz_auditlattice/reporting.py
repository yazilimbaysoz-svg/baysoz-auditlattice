# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic text, JSON and SARIF 2.1.0 reporters."""

from __future__ import annotations

import json
from typing import Any

from .checks import CATALOG, Finding
from .engine import Decision
from .model import ATTRIBUTION

APP_NAME = "baysoz-auditlattice"
VERSION = "0.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
REPOSITORY = "https://github.com/yazilimbaysoz-svg/baysoz-auditlattice"


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    return {
        level: sum(1 for item in findings if item.severity == level)
        for level in ("ERROR", "WARNING", "NOTE")
    }


def render_text(
    findings: list[Finding], policy_path: str, request_count: int, high_risk: int
) -> str:
    counts = severity_counts(findings)
    lines = [
        f"{APP_NAME} {VERSION} — {ATTRIBUTION}",
        f"Policy: {policy_path}",
        f"Requests evaluated: {request_count} (high-risk: {high_risk})",
        "Findings: "
        + f"{len(findings)} (error: {counts['ERROR']}, warning: {counts['WARNING']})",
    ]
    lines.append("-" * 72)
    if not findings:
        lines.append("No findings. Audit policy conformance verified.")
    for item in findings:
        location = f" line {item.line}" if item.line else ""
        lines.append(f"[{item.severity}] {item.rule_id} {item.title}{location}")
        lines.append(f"  {item.message}")
        lines.append(f"  source: {item.location}")
        if item.witness:
            witness = " ".join(f"{key}={value}" for key, value in item.witness)
            lines.append(f"  witness: {witness}")
    lines.append("-" * 72)
    verdict = "FAIL" if counts["ERROR"] else "PASS"
    lines.append(f"Gate: {verdict} — {ATTRIBUTION}")
    return "\n".join(lines) + "\n"


def finding_json(item: Finding) -> dict[str, Any]:
    return {
        "rule_id": item.rule_id,
        "title": item.title,
        "severity": item.severity,
        "message": item.message,
        "source": item.location,
        "line": item.line,
        "witness": item.witness_dict(),
    }


def render_json(
    findings: list[Finding], policy_path: str, request_count: int, high_risk: int
) -> str:
    payload = {
        "attribution": ATTRIBUTION,
        "tool": APP_NAME,
        "version": VERSION,
        "policy": policy_path,
        "summary": {
            "requests": request_count,
            "high_risk": high_risk,
            "findings": len(findings),
            **severity_counts(findings),
            "gate": "FAIL" if severity_counts(findings)["ERROR"] else "PASS",
        },
        "findings": [finding_json(item) for item in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_sarif(
    findings: list[Finding], policy_path: str, request_count: int, high_risk: int
) -> str:
    levels = {"ERROR": "error", "WARNING": "warning", "NOTE": "note"}
    rules = [
        {
            "id": rule_id,
            "name": title,
            "shortDescription": {"text": f"{title} ({severity.lower()}) — {ATTRIBUTION}"},
            "properties": {"vendor": ATTRIBUTION, "defaultSeverity": severity},
        }
        for rule_id, (title, severity) in sorted(CATALOG.items())
    ]
    results = []
    for item in findings:
        result: dict[str, Any] = {
            "ruleId": item.rule_id,
            "level": levels[item.severity],
            "message": {"text": item.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": item.location},
                        "region": {"startLine": max(1, item.line)},
                    }
                }
            ],
            "properties": {
                "vendor": ATTRIBUTION,
                "title": item.title,
                "witness": item.witness_dict(),
            },
        }
        results.append(result)
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": APP_NAME,
                        "version": VERSION,
                        "informationUri": REPOSITORY,
                        "organization": ATTRIBUTION,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "vendor": ATTRIBUTION,
                    "policy": policy_path,
                    "requests": request_count,
                    "highRiskRequests": high_risk,
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_decision(decision: Decision, as_json: bool) -> str:
    if as_json:
        payload = {
            "attribution": ATTRIBUTION,
            "tool": APP_NAME,
            "version": VERSION,
            "method": decision.request.method,
            "path": decision.request.path,
            "user": decision.request.user,
            "groups": list(decision.request.groups),
            "verb": decision.request.verb,
            "resource": decision.request.resource_key,
            "namespace": decision.request.namespace,
            "name": decision.request.name,
            "non_resource": decision.request.non_resource,
            "level": decision.level,
            "rule": decision.rule_index,
            "omit_stages": list(decision.omit_stages),
        }
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"
    lines = [
        f"{APP_NAME} {VERSION} — {ATTRIBUTION}",
        f"verb={decision.request.verb} resource={decision.request.resource_key} "
        f"namespace={decision.request.namespace or '<cluster>'}",
        f"decision={decision.level} via {decision.describe().split(' -> ')[-1]}",
        f"omitStages={','.join(decision.omit_stages) or '<none>'}",
        f"Attribution: {ATTRIBUTION}",
    ]
    return "\n".join(lines) + "\n"

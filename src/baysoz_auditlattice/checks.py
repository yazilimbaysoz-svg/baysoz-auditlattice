# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic rule catalog and finding generation."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from .engine import decide, rule_matches
from .http import parse_request
from .model import LEVEL_RANK, STAGES, Policy, Request, ValidationIssue

CATALOG: dict[str, tuple[str, str]] = {
    "AL001": ("invalid-api-version", "ERROR"),
    "AL002": ("invalid-kind", "ERROR"),
    "AL003": ("no-rules", "ERROR"),
    "AL004": ("invalid-level", "ERROR"),
    "AL005": ("invalid-stage", "ERROR"),
    "AL006": ("unknown-field", "WARNING"),
    "AL007": ("malformed-policy", "ERROR"),
    "AL010": ("shadowed-rule", "WARNING"),
    "AL011": ("uncovered-high-risk-request", "ERROR"),
    "AL012": ("coverage-below-threshold", "ERROR"),
    "AL020": ("sensitive-request-body-logged", "ERROR"),
    "AL030": ("all-stages-omitted", "ERROR"),
    "AL031": ("duplicate-rule", "WARNING"),
}

SEVERITY_ORDER = {"NOTE": 0, "WARNING": 1, "ERROR": 2}


@dataclass(frozen=True)
class Finding:
    """A stable, machine-readable conformance finding."""

    rule_id: str
    title: str
    severity: str
    message: str
    location: str
    line: int = 0
    witness: tuple[tuple[str, str], ...] = ()

    def witness_dict(self) -> dict[str, str]:
        return dict(self.witness)


def _finding(
    rule_id: str,
    message: str,
    location: str,
    line: int = 0,
    witness: Mapping[str, str] | None = None,
) -> Finding:
    title, severity = CATALOG[rule_id]
    pairs = tuple(sorted((witness or {}).items()))
    return Finding(rule_id, title, severity, message, location, line, pairs)


SENSITIVE_TEMPLATES: tuple[tuple[str, str], ...] = (
    ("secrets", "/api/v1/namespaces/default/secrets/body-probe"),
    ("configmaps", "/api/v1/namespaces/default/configmaps/body-probe"),
    ("serviceaccounts/token", "/api/v1/namespaces/default/serviceaccounts/default/token"),
    ("pods/exec", "/api/v1/namespaces/default/pods/body-probe/exec"),
    ("pods/attach", "/api/v1/namespaces/default/pods/body-probe/attach"),
    ("nodes/proxy", "/api/v1/nodes/worker-1/proxy"),
)


def validation_findings(issues: tuple[ValidationIssue, ...], location: str) -> list[Finding]:
    """Convert loader issues into reportable findings."""
    return [
        _finding(issue.code, issue.message, location, issue.line)
        for issue in issues
        if issue.code in CATALOG
    ]


def evaluate(
    policy: Policy,
    requests: tuple[Request, ...],
    min_coverage: float = 0.0,
    location: str | None = None,
) -> list[Finding]:
    """Evaluate requests against a policy and return every conformance finding."""
    source = location or policy.source
    findings: list[Finding] = []

    if set(policy.omit_stages) == set(STAGES):
        findings.append(
            _finding("AL030", "every audit stage is omitted; no event can be emitted", source)
        )

    decisions = [decide(policy, request) for request in requests]
    for decision in decisions:
        if decision.request.risk == "high" and decision.level == "None":
            findings.append(
                _finding(
                    "AL011",
                    f"{decision.request.tag or 'probe'} is unlogged: "
                    f"{decision.request.describe()}",
                    source,
                    witness={
                        "probe": decision.request.tag,
                        "method": decision.request.method,
                        "path": decision.request.path,
                        "user": decision.request.user,
                    },
                )
            )

    high_risk = [decision for decision in decisions if decision.request.risk == "high"]
    if high_risk and min_coverage > 0:
        covered = sum(1 for decision in high_risk if decision.level != "None")
        ratio = covered / len(high_risk)
        if ratio < min_coverage:
            findings.append(
                _finding(
                    "AL012",
                    f"high-risk audit coverage {ratio:.3f} is below required {min_coverage:.3f}",
                    source,
                    witness={"covered": str(covered), "total": str(len(high_risk))},
                )
            )

    for index, rule in enumerate(policy.rules):
        if set(rule.omit_stages) == set(STAGES):
            findings.append(
                _finding(
                    "AL030",
                    f"rule #{index + 1} omits every audit stage",
                    source,
                    rule.line,
                )
            )
        has_later = index + 1 < len(policy.rules)
        if has_later and not policy.rules[index + 1].is_universal():
            later_rule = policy.rules[index + 1]
            for request, decision in zip(requests, decisions, strict=True):
                if decision.rule_index == index and rule_matches(later_rule, request):
                    findings.append(
                        _finding(
                            "AL010",
                            f"rule #{index + 2} is shadowed by rule #{index + 1} "
                            f"on witness {request.tag or request.path}",
                            source,
                            rule.line,
                            witness={"shadowed_by": str(index + 1), "path": request.path},
                        )
                    )
                    break
        elif has_later and rule.is_universal():
            findings.append(
                _finding(
                    "AL010",
                    f"rule #{index + 2} is unreachable because rule #{index + 1} "
                    "has no selectors",
                    source,
                    rule.line,
                    witness={"shadowed_by": str(index + 1)},
                )
            )

        if LEVEL_RANK[rule.level] >= LEVEL_RANK["Request"]:
            for target, path in SENSITIVE_TEMPLATES:
                probe = parse_request(
                    {
                        "method": "POST" if target in {"pods/exec", "pods/attach"} else "GET",
                        "path": path,
                        "user": "",
                    },
                    source="synthetic",
                )
                if decide(policy, probe).rule_index != index or not rule_matches(rule, probe):
                    continue
                findings.append(
                    _finding(
                        "AL020",
                        f"rule #{index + 1} records request bodies for sensitive target "
                        f"'{target}'",
                        source,
                        rule.line,
                        witness={"level": rule.level, "target": target, "probe": path},
                    )
                )
                break

    seen: set[tuple[str, str, int, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.message, finding.line, str(finding.witness))
        if key not in seen:
            seen.add(key)
            unique.append(finding)

    for earlier in range(len(policy.rules)):
        for later in range(earlier + 1, len(policy.rules)):
            if replace(policy.rules[earlier], line=0) == replace(policy.rules[later], line=0):
                unique.append(
                    _finding(
                        "AL031",
                        f"rule #{later + 1} duplicates rule #{earlier + 1}",
                        source,
                        policy.rules[later].line,
                    )
                )

    return sorted(unique, key=lambda item: (item.rule_id, item.line, item.message))

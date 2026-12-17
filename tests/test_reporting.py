# Baysöz Labs <baysozlabs@proton.me>
"""Reporter schema and attribution tests."""

import json

from baysoz_auditlattice.checks import evaluate
from baysoz_auditlattice.corpus import builtin_requests
from baysoz_auditlattice.model import ATTRIBUTION
from baysoz_auditlattice.reporting import (
    render_json,
    render_sarif,
    render_text,
    severity_counts,
)


def test_text_report_contains_attribution_and_verdict(weak_policy):
    findings = evaluate(weak_policy, builtin_requests())
    report = render_text(findings, "weak.yaml", 14, 10)
    assert ATTRIBUTION in report
    assert "Gate: FAIL" in report
    assert "AL011" in report


def test_json_report_is_valid_and_attributed(good_policy):
    findings = evaluate(good_policy, builtin_requests())
    payload = json.loads(render_json(findings, "good.yaml", 14, 10))
    assert payload["attribution"] == ATTRIBUTION
    assert payload["summary"]["gate"] == "PASS"
    assert payload["findings"] == []


def test_sarif_report_is_valid_2_1_0(weak_policy):
    findings = evaluate(weak_policy, builtin_requests())
    payload = json.loads(render_sarif(findings, "weak.yaml", 14, 10))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["organization"] == ATTRIBUTION
    assert payload["runs"][0]["results"]
    levels = {result["level"] for result in payload["runs"][0]["results"]}
    assert levels <= {"error", "warning", "note"}
    assert all("ruleId" in result for result in payload["runs"][0]["results"])


def test_severity_counts_are_stable(good_policy):
    findings = evaluate(good_policy, builtin_requests())
    counts = severity_counts(findings)
    assert counts == {"ERROR": 0, "WARNING": 0, "NOTE": 0}

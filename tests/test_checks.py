# Baysöz Labs <baysozlabs@proton.me>
"""Finding catalog tests for the Baysöz Labs audit-policy oracle."""

from baysoz_auditlattice.checks import evaluate, validation_findings
from baysoz_auditlattice.corpus import builtin_requests
from baysoz_auditlattice.policy import load_policy

REQUESTS = builtin_requests()


def test_clean_policy_has_no_error_findings(good_policy):
    findings = evaluate(good_policy, REQUESTS)
    assert all(item.severity != "ERROR" for item in findings), findings
    codes = {item.rule_id for item in findings}
    assert "AL011" not in codes
    assert "AL020" not in codes


def test_weak_policy_reports_uncovered_and_leak(weak_policy):
    findings = evaluate(weak_policy, REQUESTS)
    codes = {item.rule_id for item in findings}
    assert "AL011" in codes
    assert "AL020" in codes
    leak = next(item for item in findings if item.rule_id == "AL020")
    assert leak.witness_dict()["target"] == "configmaps"
    assert leak.witness_dict()["level"] == "RequestResponse"


def test_shadowed_rule_has_a_concrete_witness(shadow_policy):
    findings = evaluate(shadow_policy, REQUESTS)
    shadow = [item for item in findings if item.rule_id == "AL010"]
    assert shadow
    assert all(item.witness_dict().get("shadowed_by") == "1" for item in shadow)
    assert not any(item.rule_id == "AL020" for item in findings)


def test_minimum_coverage_gate(good_policy, weak_policy):
    assert not any(
        item.rule_id == "AL012" for item in evaluate(good_policy, REQUESTS, min_coverage=1.0)
    )
    findings = evaluate(weak_policy, REQUESTS, min_coverage=1.0)
    assert any(item.rule_id == "AL012" for item in findings)


def test_duplicate_and_all_stages_omitted():
    build = load_policy(
        "apiVersion: audit.k8s.io/v1\n"
        "kind: Policy\n"
        "omitStages: [RequestReceived, ResponseStarted, ResponseComplete, Panic]\n"
        "rules:\n"
        "  - level: Metadata\n    verbs: [get]\n"
        "  - level: Metadata\n    verbs: [get]\n"
    )
    assert build.policy is not None
    codes = {item.rule_id for item in evaluate(build.policy, REQUESTS)}
    assert {"AL030", "AL031"} <= codes


def test_validation_findings_are_catalog_backed():
    build = load_policy("apiVersion: nope\nkind: Nope\nrules: []\n")
    findings = validation_findings(build.issues, "bad.yaml")
    assert {item.rule_id for item in findings} == {"AL001", "AL002", "AL003"}
    assert all(item.location == "bad.yaml" for item in findings)


def test_findings_are_deterministic(weak_policy):
    first = evaluate(weak_policy, REQUESTS)
    second = evaluate(weak_policy, REQUESTS)
    assert [item.rule_id for item in first] == [item.rule_id for item in second]
    assert first == second

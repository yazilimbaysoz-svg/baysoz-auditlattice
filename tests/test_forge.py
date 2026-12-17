# Baysöz Labs <baysozlabs@proton.me>
"""Adversarial witness forging tests."""

from baysoz_auditlattice.engine import decide
from baysoz_auditlattice.forge import forge_bypasses
from baysoz_auditlattice.http import parse_request
from baysoz_auditlattice.model import Policy, Rule, ResourceSelector
from baysoz_auditlattice.policy import load_policy


def test_builtin_bypasses_are_genuine(weak_policy):
    bypasses = forge_bypasses(weak_policy, limit=20)
    assert bypasses
    for item in bypasses:
        request = parse_request({"method": item.method, "path": item.path, "user": item.user})
        decision = decide(weak_policy, request)
        assert decision.level == item.level
        assert decision.level in {"None", "Metadata", "Request"}


def test_selector_mutations_produce_unlisted_user_bypass():
    policy = Policy(
        "audit.k8s.io/v1",
        "Policy",
        (
            Rule(
                level="Metadata",
                users=["trusted-user"],
                resources=(ResourceSelector(group="", resource="secrets"),),
            ),
            Rule(level="None"),
        ),
    )
    bypasses = forge_bypasses(policy, limit=20)
    assert any("unlisted user" in item.reason for item in bypasses)
    assert any(item.user == "forged-unlisted-user" for item in bypasses)


def test_limit_and_determinism(good_policy):
    first = forge_bypasses(good_policy, limit=3)
    second = forge_bypasses(good_policy, limit=3)
    assert len(first) == len(second)
    assert first == second
    assert len(first) <= 3


def test_clean_policy_has_no_none_level_bypasses(good_policy):
    bypasses = forge_bypasses(good_policy, limit=50)
    assert not any(item.level == "None" for item in bypasses)


def test_loader_policy_accepts_forge(weak_policy):
    build = load_policy(
        "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n"
        "  - level: Metadata\n    verbs: [get]\n    namespaces: [prod]\n"
    )
    assert build.policy is not None
    assert isinstance(forge_bypasses(build.policy), list)

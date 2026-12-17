# Baysöz Labs <baysozlabs@proton.me>
"""Engine, loader and canonicalization tests."""

import pytest

from baysoz_auditlattice.engine import decide, rule_matches, wildcard_match
from baysoz_auditlattice.http import RequestError, parse_request
from baysoz_auditlattice.model import ResourceSelector, Rule
from baysoz_auditlattice.policy import load_policy


def test_wildcard_match_is_limited_to_star():
    assert wildcard_match("*", "anything")
    assert wildcard_match("pods*", "pods/exec")
    assert wildcard_match("*secret*", "my-secrets")
    assert not wildcard_match("pods?", "pods1")
    assert not wildcard_match("[abc]", "a")
    assert not wildcard_match("pods", "pod")


def test_parse_resource_paths():
    request = parse_request(
        {
            "method": "GET",
            "path": "/apis/apps/v1/namespaces/prod/deployments/api/status",
            "user": "alice",
            "groups": ["devs", "ops"],
        }
    )
    assert request.group == "apps"
    assert request.version == "v1"
    assert request.namespace == "prod"
    assert request.resource == "deployments"
    assert request.name == "api"
    assert request.subresource == "status"
    assert request.verb == "get"
    assert request.groups == ("devs", "ops")


def test_parse_collection_and_cluster_scoped_paths():
    listing = parse_request({"method": "GET", "path": "/api/v1/namespaces/prod/pods"})
    assert listing.verb == "list"
    assert listing.name == ""
    cluster = parse_request({"method": "DELETE", "path": "/api/v1/secrets/old"})
    assert cluster.verb == "delete"
    assert cluster.namespace == ""
    assert cluster.name == "old"


def test_parse_upgrade_subresources_and_explicit_verb():
    exec_request = parse_request(
        {"method": "GET", "path": "/api/v1/namespaces/prod/pods/api/exec"}
    )
    assert exec_request.verb == "create"
    assert exec_request.resource_key == "pods/exec"
    override = parse_request(
        {"method": "POST", "path": "/api/v1/namespaces/prod/pods", "verb": "impersonate"}
    )
    assert override.verb == "impersonate"


def test_parse_non_resource_request_and_impersonation():
    request = parse_request(
        {"path": "/metrics", "method": "GET", "headers": ["Impersonate-User: admin"]}
    )
    assert request.non_resource
    assert request.impersonated
    assert request.verb == "get"


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/namespaces/../secrets/x",
        "/api/v1/namespaces/%2e%2e/secrets/x",
        "/api/v1/namespaces/prod//secrets",
        "/api/v1/namespaces/prod/secrets/x/extra/tail",
        "/unknown/v1/pods",
    ],
)
def test_non_canonical_paths_are_rejected(path):
    with pytest.raises(RequestError):
        parse_request({"method": "GET", "path": path})


def test_rule_matching_respects_every_selector():
    rule = Rule(
        level="Metadata",
        users=["alice", "bob"],
        user_groups=["sre"],
        verbs=["get", "list"],
        resources=(ResourceSelector(group="", resource="secrets"),),
        namespaces=["prod"],
    )
    request = parse_request(
        {
            "method": "GET",
            "path": "/api/v1/namespaces/prod/secrets/db",
            "user": "alice",
            "groups": ["sre"],
        }
    )
    assert rule_matches(rule, request)
    assert not rule_matches(rule, parse_request({"path": "/api/v1/namespaces/dev/secrets/db"}))
    assert not rule_matches(rule, parse_request({"path": "/api/v1/namespaces/prod/pods/db"}))


def test_subresource_selector_and_resource_names():
    rule = Rule(
        level="Metadata",
        resources=(
            ResourceSelector(
                group="",
                resource="pods",
                subresources=("exec",),
                resource_names=("api-*",),
            ),
        ),
    )
    match = parse_request({"path": "/api/v1/namespaces/prod/pods/api-7/exec"})
    assert rule_matches(rule, match)
    wrong_name = parse_request({"path": "/api/v1/namespaces/prod/pods/web-1/exec"})
    assert not rule_matches(rule, wrong_name)


def test_first_match_wins_and_default_is_none(good_policy):
    request = parse_request({"path": "/api/v1/namespaces/prod/secrets/db", "user": "deploy-bot"})
    decision = decide(good_policy, request)
    assert decision.level == "Metadata"
    assert decision.rule_index == 1
    proxy = parse_request(
        {"path": "/api/v1/namespaces/prod/secrets/db", "user": "system:kube-proxy"}
    )
    assert decide(good_policy, proxy).level == "None"
    empty_build = load_policy("apiVersion: audit.k8s.io/v1\nkind: Policy\nrules: []")
    assert empty_build.policy is not None
    assert decide(empty_build.policy, request).rule_index is None


def test_loader_captures_typos_and_lines():
    build = load_policy(
        "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n"
        "  - level: Metadata\n    verb: get\n  - level: BOGUS\n"
    )
    assert build.policy is not None
    assert len(build.policy.rules) == 1
    codes = {issue.code for issue in build.issues}
    assert codes == {"AL006", "AL004"}
    assert any(issue.line == 4 for issue in build.issues)

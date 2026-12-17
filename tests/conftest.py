# Baysöz Labs <baysozlabs@proton.me>
"""Shared fixtures for the Baysöz Labs audit-policy oracle test suite."""

import pytest

from baysoz_auditlattice.policy import load_policy

GOOD_POLICY = """\
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - RequestReceived
rules:
  - level: None
    users: ["system:kube-proxy"]
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
      - group: ""
        resources: ["pods", "serviceaccounts"]
      - group: "rbac.authorization.k8s.io"
        resources: ["rolebindings", "clusterrolebindings"]
      - group: "apiextensions.k8s.io"
        resources: ["customresourcedefinitions"]
      - group: ""
        resources: ["nodes"]
  - level: Metadata
    nonResourceURLs: ["/metrics"]
  - level: None
"""

WEAK_POLICY = """\
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
    resources:
      - group: ""
        resources: ["secrets"]
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["configmaps"]
"""

SHADOW_POLICY = """\
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["secrets"]
"""


@pytest.fixture
def good_policy():
    build = load_policy(GOOD_POLICY, "good.yaml")
    assert build.policy is not None
    assert build.issues == ()
    return build.policy


@pytest.fixture
def weak_policy():
    build = load_policy(WEAK_POLICY, "weak.yaml")
    assert build.policy is not None
    return build.policy


@pytest.fixture
def shadow_policy():
    build = load_policy(SHADOW_POLICY, "shadow.yaml")
    assert build.policy is not None
    return build.policy

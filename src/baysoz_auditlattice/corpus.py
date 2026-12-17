# Baysöz Labs <baysozlabs@proton.me>
"""Built-in adversarial corpus and JSONL request-corpus loader."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from .http import RequestError, parse_request
from .model import Request

ADVERSARIAL_PROBES: tuple[Mapping[str, Any], ...] = (
    {
        "tag": "secret-read",
        "method": "GET",
        "path": "/api/v1/namespaces/production/secrets/app-credentials",
        "user": "deploy-bot",
        "groups": ["system:authenticated"],
        "risk": "high",
    },
    {
        "tag": "secret-list-cluster",
        "method": "GET",
        "path": "/api/v1/secrets",
        "user": "system:serviceaccount:ops:auditor",
        "groups": ["system:authenticated"],
        "risk": "high",
    },
    {
        "tag": "secret-delete",
        "method": "DELETE",
        "path": "/api/v1/namespaces/production/secrets/app-credentials",
        "user": "release-engineer",
        "groups": ["system:authenticated"],
        "risk": "high",
    },
    {
        "tag": "token-mint",
        "method": "POST",
        "path": "/api/v1/namespaces/default/serviceaccounts/deployer/token",
        "user": "deploy-bot",
        "groups": ["system:authenticated"],
        "risk": "high",
    },
    {
        "tag": "pod-exec",
        "method": "POST",
        "path": "/api/v1/namespaces/production/pods/api-7/exec",
        "user": "oncall-engineer",
        "groups": ["system:authenticated"],
        "risk": "high",
    },
    {
        "tag": "pod-attach",
        "method": "GET",
        "path": "/api/v1/namespaces/production/pods/api-7/attach",
        "user": "oncall-engineer",
        "groups": ["system:authenticated"],
        "risk": "high",
    },
    {
        "tag": "node-proxy",
        "method": "GET",
        "path": "/api/v1/nodes/worker-1/proxy/api/v1/pods",
        "user": "system:node:worker-1",
        "groups": ["system:nodes"],
        "risk": "high",
    },
    {
        "tag": "rbac-bind",
        "method": "POST",
        "path": "/apis/rbac.authorization.k8s.io/v1/namespaces/production/rolebindings",
        "user": "cluster-admin",
        "groups": ["system:masters", "system:authenticated"],
        "risk": "high",
    },
    {
        "tag": "crd-write",
        "method": "PATCH",
        "path": "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com",
        "user": "cluster-admin",
        "groups": ["system:masters"],
        "risk": "high",
    },
    {
        "tag": "impersonated-secret",
        "method": "GET",
        "path": "/api/v1/namespaces/kube-system/secrets/bootstrap-token",
        "user": "gateway",
        "groups": ["system:authenticated"],
        "headers": ["Impersonate-User: cluster-admin"],
        "risk": "high",
    },
    {
        "tag": "configmap-read",
        "method": "GET",
        "path": "/api/v1/namespaces/production/configmaps/app-config",
        "user": "deploy-bot",
        "groups": ["system:authenticated"],
        "risk": "medium",
    },
    {
        "tag": "metrics",
        "method": "GET",
        "path": "/metrics",
        "user": "system:serviceaccount:monitoring:prometheus",
        "groups": ["system:authenticated"],
        "risk": "normal",
    },
    {
        "tag": "pod-create",
        "method": "POST",
        "path": "/api/v1/namespaces/production/pods",
        "user": "deploy-bot",
        "groups": ["system:authenticated"],
        "risk": "normal",
    },
    {
        "tag": "pod-list",
        "method": "GET",
        "path": "/api/v1/namespaces/production/pods",
        "user": "deploy-bot",
        "groups": ["system:authenticated"],
        "risk": "normal",
    },
)

SENSITIVE_TAGS = frozenset(
    {
        "secret-read",
        "secret-list-cluster",
        "secret-delete",
        "token-mint",
        "pod-exec",
        "pod-attach",
        "node-proxy",
        "impersonated-secret",
        "configmap-read",
    }
)


def builtin_requests() -> tuple[Request, ...]:
    """Return the built-in adversarial probe corpus as canonical requests."""
    return tuple(
        parse_request(item, source="builtin") for item in ADVERSARIAL_PROBES
    )


def load_requests(path: str | Path) -> tuple[Request, ...]:
    """Load a newline-delimited JSON corpus of API request records."""
    requests: list[Request] = []
    with Path(path).open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RequestError(f"{path}:{number}: invalid JSON: {exc.msg}") from exc
            try:
                requests.append(parse_request(record, source=f"{path}:{number}"))
            except RequestError as exc:
                raise RequestError(f"{path}:{number}: {exc}") from exc
    return tuple(requests)

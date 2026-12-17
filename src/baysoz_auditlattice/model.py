# Baysöz Labs <baysozlabs@proton.me>
"""Core data model for the offline Kubernetes audit-policy oracle."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
LEVELS = ("None", "Metadata", "Request", "RequestResponse")
LEVEL_RANK = {name: index for index, name in enumerate(LEVELS)}
STAGES = ("RequestReceived", "ResponseStarted", "ResponseComplete", "Panic")
SENSITIVE_RESOURCES = frozenset(
    {
        "secrets",
        "configmaps",
        "serviceaccounts/token",
        "pods/exec",
        "pods/attach",
        "nodes/proxy",
    }
)


@dataclass(frozen=True)
class ResourceSelector:
    """One `resources` entry of an audit.k8s.io/v1 policy rule."""

    group: str = ""
    version: str = ""
    resource: str = ""
    subresources: tuple[str, ...] = ()
    resource_names: tuple[str, ...] = ()

    def describe(self) -> str:
        group = self.group or '""'
        target = self.resource or "*"
        parts = [f"group={group}", f"version={self.version or '*'}", f"resource={target}"]
        if self.subresources:
            parts.append("subresources=" + ",".join(self.subresources))
        if self.resource_names:
            parts.append("names=" + ",".join(self.resource_names))
        return " ".join(parts)


@dataclass(frozen=True)
class Rule:
    """A single first-match-wins audit policy rule."""

    level: str
    users: tuple[str, ...] = ()
    user_groups: tuple[str, ...] = ()
    verbs: tuple[str, ...] = ()
    resources: tuple[ResourceSelector, ...] = ()
    non_resource_urls: tuple[str, ...] = ()
    namespaces: tuple[str, ...] = ()
    omit_stages: tuple[str, ...] = ()
    line: int = 0

    def is_universal(self) -> bool:
        return not any(
            (
                self.users,
                self.user_groups,
                self.verbs,
                self.resources,
                self.non_resource_urls,
                self.namespaces,
            )
        )


@dataclass(frozen=True)
class Policy:
    """A normalized audit policy document."""

    api_version: str
    kind: str
    rules: tuple[Rule, ...]
    omit_stages: tuple[str, ...] = ()
    source: str = "<policy>"


@dataclass(frozen=True)
class Request:
    """An API request reduced to the attributes an audit policy can match."""

    method: str
    path: str
    user: str = ""
    groups: tuple[str, ...] = ()
    verb: str = ""
    group: str = ""
    version: str = ""
    resource: str = ""
    subresource: str = ""
    namespace: str = ""
    name: str = ""
    non_resource: bool = False
    impersonated: bool = False
    risk: str = "normal"
    tag: str = ""
    source: str = ""
    fields: Mapping[str, Any] = field(default_factory=dict)

    @property
    def resource_key(self) -> str:
        if self.subresource:
            return f"{self.resource}/{self.subresource}"
        return self.resource

    def describe(self) -> str:
        identity = f"user={self.user or '<unknown>'}"
        if self.impersonated:
            identity += " (impersonated)"
        target = self.path
        return f"{self.method} {target} [{identity}]"


@dataclass(frozen=True)
class ValidationIssue:
    """A structural problem found while loading a policy document."""

    code: str
    message: str
    line: int = 0


@dataclass(frozen=True)
class PolicyBuild:
    """Result of loading a policy: normalized rules plus non-fatal issues."""

    policy: Policy | None
    issues: tuple[ValidationIssue, ...] = ()

# Baysöz Labs <baysozlabs@proton.me>
"""First-match-wins audit policy evaluation engine."""

from __future__ import annotations

from dataclasses import dataclass

from .model import Policy, Request, ResourceSelector, Rule


@dataclass(frozen=True)
class Decision:
    """Outcome of evaluating one request against one policy."""

    request: Request
    level: str
    rule_index: int | None
    omit_stages: tuple[str, ...]

    @property
    def logged(self) -> bool:
        return self.level != "None"

    def describe(self) -> str:
        if self.rule_index is None:
            origin = "default (no rule matched)"
        else:
            origin = f"rule #{self.rule_index + 1} (level {self.level})"
        return f"{self.request.describe()} -> {origin}"


def wildcard_match(pattern: str, value: str) -> bool:
    """Match '*' wildcards only; unlike fnmatch, no character classes or '?'."""
    if pattern == "*" or pattern == value:
        return True
    if "*" not in pattern:
        return False
    pieces = pattern.split("*")
    if not value.startswith(pieces[0]) or not value.endswith(pieces[-1]):
        return False
    cursor = len(pieces[0])
    for piece in pieces[1:-1]:
        position = value.find(piece, cursor)
        if position < 0:
            return False
        cursor = position + len(piece)
    return len(value) - len(pieces[-1]) >= cursor


def _any_match(patterns: tuple[str, ...], value: str) -> bool:
    return any(wildcard_match(pattern, value) for pattern in patterns)


def selector_matches(selector: ResourceSelector, request: Request) -> bool:
    """Check one resources entry against a resource request."""
    if request.non_resource:
        return False
    if not wildcard_match(selector.group or "", request.group):
        return False
    if selector.version and not wildcard_match(selector.version, request.version):
        return False
    target = request.resource_key
    selector_target = selector.resource
    if not selector_target:
        return False
    resource_ok = wildcard_match(selector_target, request.resource)
    if selector_target == "*":
        resource_ok = True
    if not resource_ok and "/" in selector_target:
        resource_ok = wildcard_match(selector_target, target)
    if not resource_ok:
        return False
    if selector.subresources:
        if not request.subresource or not _any_match(selector.subresources, request.subresource):
            return False
    if selector.resource_names:
        if not request.name or not _any_match(selector.resource_names, request.name):
            return False
    return True


def rule_matches(rule: Rule, request: Request) -> bool:
    """A rule matches only when every selector it declares matches the request."""
    if rule.users and not _any_match(rule.users, request.user):
        return False
    if rule.user_groups and not any(
        _any_match(rule.user_groups, group) for group in request.groups
    ):
        return False
    if rule.verbs and not _any_match(rule.verbs, request.verb):
        return False

    resource_ok = any(selector_matches(item, request) for item in rule.resources)
    non_resource_ok = bool(rule.non_resource_urls) and request.non_resource and _any_match(
        rule.non_resource_urls, request.path
    )
    if rule.resources or rule.non_resource_urls:
        if not (resource_ok or non_resource_ok):
            return False

    if rule.namespaces and not _any_match(rule.namespaces, request.namespace):
        return False
    return True


def decide(policy: Policy, request: Request) -> Decision:
    """Return the level selected by the first matching rule, or default None."""
    for index, rule in enumerate(policy.rules):
        if rule_matches(rule, request):
            return Decision(request, rule.level, index, rule.omit_stages)
    return Decision(request, "None", None, policy.omit_stages)

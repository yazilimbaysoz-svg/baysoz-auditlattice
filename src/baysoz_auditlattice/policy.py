# Baysöz Labs <baysozlabs@proton.me>
"""Strict loader and validator for audit.k8s.io/v1 policy documents."""

from __future__ import annotations

from typing import Any, Mapping

import yaml

from .model import (
    LEVELS,
    STAGES,
    Policy,
    PolicyBuild,
    ResourceSelector,
    Rule,
    ValidationIssue,
)

RULE_KEYS = frozenset(
    {
        "level",
        "users",
        "userGroups",
        "verbs",
        "resources",
        "nonResourceURLs",
        "namespaces",
        "omitStages",
    }
)
TOP_KEYS = frozenset({"apiVersion", "kind", "rules", "omitStages"})
SELECTOR_KEYS = frozenset(
    {"group", "version", "resource", "resources", "resourceNames", "subresources"}
)


def _string(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    raise ValueError(f"expected a scalar string, got {type(value).__name__}")


def _strings(value: Any, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, int, float)) or isinstance(value, bool):
        return (_string(value),)
    if isinstance(value, (list, tuple)):
        return tuple(_string(item) for item in value)
    raise ValueError(f"{field} must be a string or a list of strings")


def _line_map(text: str) -> tuple[int, dict[int, int]]:
    try:
        node = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError:
        return 0, {}
    if node is None or not isinstance(node, yaml.MappingNode):
        return 0, {}
    locations: dict[int, int] = {0: node.start_mark.line + 1}
    for _, (key_node, value_node) in enumerate(node.value):
        try:
            is_rules = _string(key_node.value) == "rules"
        except ValueError:
            is_rules = False
        if is_rules and isinstance(value_node, yaml.SequenceNode):
            for position, item in enumerate(value_node.value):
                locations[position] = item.start_mark.line + 1
    return locations[0], locations


def _selectors(value: Any, field: str) -> tuple[ResourceSelector, ...]:
    if isinstance(value, str):
        return (ResourceSelector(resource=value),)
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} entries must be mappings")
    unknown = sorted(str(key) for key in set(value) - SELECTOR_KEYS)
    if unknown:
        raise ValueError(f"{field} has unknown keys: {', '.join(unknown)}")
    raw_resources = value.get("resources", value.get("resource", ""))
    names = _strings(raw_resources, "resources") or ("*",)
    group = _string(value.get("group", ""))
    version = _string(value.get("version", ""))
    resource_names = _strings(value.get("resourceNames"), "resourceNames")
    subresources = _strings(value.get("subresources"), "subresources")
    return tuple(
        ResourceSelector(group, version, name, subresources, resource_names) for name in names
    )


def load_policy(text: str, source: str = "<policy>") -> PolicyBuild:
    """Parse a policy, collecting validation issues without aborting on bad rules."""
    issues: list[ValidationIssue] = []
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        problem = getattr(exc, "problem", str(exc))
        issues.append(ValidationIssue("AL007", f"invalid YAML: {problem}"))
        return PolicyBuild(None, tuple(issues))
    if not isinstance(document, Mapping):
        issues.append(ValidationIssue("AL007", "policy document must be a YAML mapping"))
        return PolicyBuild(None, tuple(issues))

    top_line, rule_lines = _line_map(text)
    for key in sorted(str(key) for key in set(document) - TOP_KEYS):
        issues.append(
            ValidationIssue("AL006", f"unknown top-level key '{key}'", top_line)
        )

    api_version = _string(document.get("apiVersion", ""))
    kind = _string(document.get("kind", ""))
    if api_version != "audit.k8s.io/v1":
        issues.append(
            ValidationIssue("AL001", "apiVersion must be 'audit.k8s.io/v1'", top_line)
        )
    if kind != "Policy":
        issues.append(ValidationIssue("AL002", "kind must be 'Policy'", top_line))

    policy_stages: tuple[str, ...] = ()
    try:
        policy_stages = _strings(document.get("omitStages"), "omitStages")
        for stage in policy_stages:
            if stage not in STAGES:
                issues.append(
                    ValidationIssue("AL005", f"unknown omitStages value '{stage}'", top_line)
                )
    except ValueError as exc:
        issues.append(ValidationIssue("AL005", str(exc), top_line))

    raw_rules = document.get("rules")
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, (list, tuple)):
        issues.append(ValidationIssue("AL007", "rules must be a list", top_line))
        raw_rules = []
    if not raw_rules:
        issues.append(
            ValidationIssue("AL003", "policy has no rules; every request is unlogged", top_line)
        )

    rules: list[Rule] = []
    for position, raw in enumerate(raw_rules):
        line = rule_lines.get(position, top_line)
        if not isinstance(raw, Mapping):
            issues.append(ValidationIssue("AL007", "rule must be a mapping", line))
            continue
        unknown = sorted(str(key) for key in set(raw) - RULE_KEYS)
        for key in unknown:
            issues.append(
                ValidationIssue("AL006", f"rule has unknown key '{key}'", line)
            )
        level = _string(raw.get("level", ""))
        if level not in LEVELS:
            issues.append(
                ValidationIssue("AL004", f"invalid or missing level '{level}'", line)
            )
            continue
        try:
            rule_stages = _strings(raw.get("omitStages"), "omitStages")
            for stage in rule_stages:
                if stage not in STAGES:
                    issues.append(
                        ValidationIssue("AL005", f"unknown omitStages value '{stage}'", line)
                    )
            raw_resources = raw.get("resources") or []
            if not isinstance(raw_resources, (list, tuple)):
                raise ValueError("resources must be a list")
            resources = tuple(
                selector
                for item in raw_resources
                for selector in _selectors(item, "resources")
            )
            rules.append(
                Rule(
                    level=level,
                    users=_strings(raw.get("users"), "users"),
                    user_groups=_strings(raw.get("userGroups"), "userGroups"),
                    verbs=_strings(raw.get("verbs"), "verbs"),
                    resources=resources,
                    non_resource_urls=_strings(
                        raw.get("nonResourceURLs"), "nonResourceURLs"
                    ),
                    namespaces=_strings(raw.get("namespaces"), "namespaces"),
                    omit_stages=rule_stages,
                    line=line,
                )
            )
        except ValueError as exc:
            issues.append(ValidationIssue("AL007", str(exc), line))

    return PolicyBuild(
        Policy(api_version, kind, tuple(rules), policy_stages, source),
        tuple(issues),
    )

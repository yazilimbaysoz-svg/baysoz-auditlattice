# Baysöz Labs <baysozlabs@proton.me>
"""Bounded adversarial witness forging against audit-policy selectors."""

from __future__ import annotations

from dataclasses import dataclass

from .corpus import builtin_requests
from .engine import decide
from .http import parse_request
from .model import LEVELS, LEVEL_RANK, Policy, Request


@dataclass(frozen=True)
class Bypass:
    """A concrete request that a policy under-logs."""

    tag: str
    method: str
    path: str
    user: str
    verb: str
    resource: str
    level: str
    rule: str
    reason: str

    def as_dict(self) -> dict[str, str]:
        return {
            "tag": self.tag,
            "method": self.method,
            "path": self.path,
            "user": self.user,
            "verb": self.verb,
            "resource": self.resource,
            "level": self.level,
            "rule": self.rule,
            "reason": self.reason,
        }


def _bypass(request: Request, level: str, rule_index: int | None, reason: str) -> Bypass:
    rule = "default" if rule_index is None else f"#{rule_index + 1}"
    return Bypass(
        request.tag or "probe",
        request.method,
        request.path,
        request.user,
        request.verb,
        request.resource_key,
        level,
        rule,
        reason,
    )


def forge_bypasses(policy: Policy, limit: int = 10, include_weak: bool = True) -> list[Bypass]:
    """Forge bounded variants that defeat selector-specific audit rules."""
    results: list[Bypass] = []
    seen: set[tuple[str, str, str]] = set()

    def record(request: Request, reason: str, expected_rank: int) -> None:
        decision = decide(policy, request)
        weak = decision.level == "None" or (
            include_weak and LEVEL_RANK[decision.level] < expected_rank
        )
        if not weak:
            return
        key = (request.method, request.path, request.user)
        if key in seen:
            return
        seen.add(key)
        detail = (
            reason
            if decision.level == "None"
            else f"{reason}; level {decision.level} is below {LEVELS[expected_rank]}"
        )
        results.append(_bypass(request, decision.level, decision.rule_index, detail))

    for request in builtin_requests():
        if request.risk == "high":
            record(
                request,
                "built-in high-risk probe is under-logged",
                LEVEL_RANK["RequestResponse"],
            )

    for index, rule in enumerate(policy.rules):
        expected_rank = LEVEL_RANK[rule.level]
        for request in builtin_requests():
            if request.risk != "high":
                continue
            original = request.fields
            variants: list[tuple[dict[str, object], str]] = []
            if rule.users and not any(item == "*" for item in rule.users):
                variant = dict(original)
                variant["user"] = "forged-unlisted-user"
                variants.append((variant, f"unlisted user against rule #{index + 1}"))
            if rule.user_groups and not any(item == "*" for item in rule.user_groups):
                variant = dict(original)
                variant["groups"] = ["forged-unlisted-group"]
                variants.append((variant, f"unlisted group against rule #{index + 1}"))
            if rule.namespaces and request.namespace:
                variant = dict(original)
                variant["path"] = request.path.replace(
                    f"/namespaces/{request.namespace}/", "/namespaces/forged-ns/", 1
                )
                variants.append((variant, f"unlisted namespace against rule #{index + 1}"))
            if rule.verbs and "patch" not in rule.verbs:
                variant = dict(original)
                variant["method"] = "PATCH"
                variants.append((variant, f"unlisted verb against rule #{index + 1}"))
            for variant, reason in variants:
                forged = parse_request(variant, source="forge")
                record(forged, reason, expected_rank)

    results.sort(key=lambda item: (item.reason, item.path, item.user))
    return results[:limit]

# Baysöz Labs <baysozlabs@proton.me>
"""HTTP path canonicalization for Kubernetes API requests."""

from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import unquote

from .model import Request

NON_RESOURCE_ROOTS = frozenset(
    {"healthz", "readyz", "livez", "version", "metrics", "openapi"}
)
UPGRADE_SUBRESOURCES = frozenset({"exec", "attach", "portforward", "proxy"})
WRITE_VERBS = frozenset({"create", "update", "patch", "delete", "deletecollection"})


class RequestError(ValueError):
    """Raised when a request record cannot be canonicalized."""


def _strings(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    if isinstance(value, (list, tuple)):
        return tuple(str(part) for part in value)
    raise RequestError("groups must be a string or a list of strings")


def _segment(value: str) -> str:
    decoded = unquote(value)
    if value in {".", ".."} or decoded in {".", ".."}:
        raise RequestError(f"non-canonical path segment '{value}'")
    if "/" in decoded or "%" in decoded:
        raise RequestError(f"encoded delimiter in path segment '{value}'")
    return decoded


def _method_verb(method: str, has_name: bool, subresource: str) -> str:
    if subresource in UPGRADE_SUBRESOURCES:
        return "create"
    if method == "GET":
        return "get" if has_name else "list"
    if method == "HEAD":
        return "get" if has_name else "list"
    if method == "POST" and subresource == "token":
        return "create"
    return {
        "POST": "create",
        "PUT": "update",
        "PATCH": "patch",
        "DELETE": "delete",
    }.get(method, method.lower())


def parse_request(data: Mapping[str, Any], source: str = "") -> Request:
    """Convert a JSON request record into audit-policy match attributes."""
    if not isinstance(data, Mapping):
        raise RequestError("request record must be a JSON object")
    raw_path = data.get("path")
    if not isinstance(raw_path, str) or not raw_path.startswith("/"):
        raise RequestError("request path must be a string starting with '/'")
    if "//" in raw_path or raw_path.endswith("/") and raw_path != "/":
        raise RequestError(f"non-canonical request path '{raw_path}'")

    method = str(data.get("method", "GET")).upper()
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
        raise RequestError(f"unsupported HTTP method '{method}'")

    user = str(data.get("user", data.get("username", "")))
    groups = _strings(data.get("groups"))
    impersonated = bool(data.get("impersonated", False))
    for header in data.get("headers", []) or []:
        if isinstance(header, str) and header.lower().startswith("impersonate-"):
            impersonated = True

    segments = [_segment(part) for part in raw_path.split("/") if part]
    if not segments:
        raise RequestError("empty request path")

    verb_override = str(data.get("verb", "")).lower()
    bare_api_root = segments[0] in {"api", "apis"} and len(segments) == 1
    if segments[0] in NON_RESOURCE_ROOTS or bare_api_root:
        return Request(
            method=method,
            path=raw_path,
            user=user,
            groups=groups,
            verb=verb_override or method.lower(),
            non_resource=True,
            impersonated=impersonated,
            risk=str(data.get("risk", "normal")),
            tag=str(data.get("tag", "")),
            source=source or str(data.get("source", "")),
            fields=data,
        )

    if segments[0] == "api":
        if len(segments) < 2:
            raise RequestError("resource path is missing an API version")
        group, version, index = "", segments[1], 2
    elif segments[0] == "apis":
        if len(segments) < 3:
            raise RequestError("grouped resource path is missing group/version")
        group, version, index = segments[1], segments[2], 3
    else:
        raise RequestError(f"unknown API path prefix '{segments[0]}'")

    namespace = ""
    if index < len(segments) and segments[index] == "namespaces":
        index += 1
        if index >= len(segments):
            raise RequestError("namespaces segment is missing a name")
        namespace = segments[index]
        index += 1
    if index >= len(segments):
        raise RequestError("resource path is missing a resource")

    resource = segments[index]
    index += 1
    name = ""
    subresource = ""
    if index < len(segments):
        name = segments[index]
        index += 1
    if index < len(segments):
        subresource = segments[index]
        index += 1
    if index < len(segments) and subresource != "proxy":
        raise RequestError(f"unrecognized path suffix '{segments[index]}'")

    return Request(
        method=method,
        path=raw_path,
        user=user,
        groups=groups,
        verb=verb_override or _method_verb(method, bool(name), subresource),
        group=group,
        version=version,
        resource=resource,
        subresource=subresource,
        namespace=namespace,
        name=name,
        impersonated=impersonated,
        risk=str(data.get("risk", "normal")),
        tag=str(data.get("tag", "")),
        source=source or str(data.get("source", "")),
        fields=data,
    )

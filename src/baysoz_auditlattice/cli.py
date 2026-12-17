# Baysöz Labs <baysozlabs@proton.me>
"""Command-line interface for baysoz-auditlattice."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .checks import SEVERITY_ORDER, evaluate, validation_findings
from .corpus import builtin_requests, load_requests
from .engine import decide
from .forge import forge_bypasses
from .http import RequestError, parse_request
from .model import ATTRIBUTION, PolicyBuild
from .policy import load_policy
from .reporting import (
    APP_NAME,
    VERSION,
    render_decision,
    render_json,
    render_sarif,
    render_text,
)

EPILOG = f"By Baysöz Labs <baysozlabs@proton.me> — {APP_NAME} {VERSION}"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description=(
            "Offline Kubernetes audit-policy coverage, shadowing and leakage oracle. "
            "By Baysöz Labs <baysozlabs@proton.me>."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {VERSION} — {ATTRIBUTION}",
        help="show version and attribution",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser(
        "check",
        help="evaluate a policy against adversarial requests and emit CI findings",
        description="Evaluate audit policy conformance. By Baysöz Labs <baysozlabs@proton.me>.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    check.add_argument("--policy", required=True, type=Path, help="audit.k8s.io/v1 YAML policy")
    check.add_argument("--requests", type=Path, help="optional JSONL request corpus")
    check.add_argument(
        "--corpus",
        choices=("builtin", "none"),
        default="builtin",
        help="built-in adversarial corpus (default: builtin)",
    )
    check.add_argument(
        "--min-coverage",
        type=float,
        default=0.0,
        help="required fraction of high-risk requests logged (0.0 disables)",
    )
    check.add_argument(
        "--fail-on",
        choices=("error", "warning", "note", "never"),
        default="error",
        help="lowest finding severity that fails the gate (default: error)",
    )
    check.add_argument(
        "--format", choices=("text", "json", "sarif"), default="text", help="report format"
    )
    check.add_argument("--output", type=Path, help="write report to a file")

    explain = commands.add_parser(
        "explain",
        help="show the exact rule chosen for one API request",
        description="Explain one audit decision. By Baysöz Labs <baysozlabs@proton.me>.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    explain.add_argument("--policy", required=True, type=Path, help="audit policy YAML")
    explain.add_argument("--path", required=True, help="request path, e.g. /api/v1/.../secrets/x")
    explain.add_argument("--method", default="GET", help="HTTP method (default: GET)")
    explain.add_argument("--user", default="", help="authenticated username")
    explain.add_argument("--groups", default="", help="comma-separated user groups")
    explain.add_argument("--format", choices=("text", "json"), default="text")

    forge = commands.add_parser(
        "forge",
        help="forge bounded adversarial requests that bypass the policy",
        description="Forge bypass witnesses. By Baysöz Labs <baysozlabs@proton.me>.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    forge.add_argument("--policy", required=True, type=Path, help="audit policy YAML")
    forge.add_argument("--limit", type=int, default=10, help="maximum witnesses (default: 10)")
    forge.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def _read_policy(parser: argparse.ArgumentParser, path: Path) -> PolicyBuild:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        parser.error(f"cannot read policy {path}: {exc}")
    build = load_policy(text, str(path))
    for issue in build.issues:
        if issue.code in {"AL001", "AL002", "AL007"}:
            parser.error(f"{path}: {issue.message}")
    if build.policy is None:
        parser.error(f"{path}: policy could not be loaded")
    return build


def _emit(parser: argparse.ArgumentParser, report: str, output: Path | None) -> None:
    if output is None:
        sys.stdout.write(report)
        return
    try:
        output.write_text(report, encoding="utf-8")
    except OSError as exc:
        parser.error(f"cannot write report {output}: {exc}")


def _run_check(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not 0.0 <= args.min_coverage <= 1.0:
        parser.error("--min-coverage must be between 0.0 and 1.0")
    build = _read_policy(parser, args.policy)
    requests = list(builtin_requests()) if args.corpus == "builtin" else []
    if args.requests is not None:
        try:
            requests.extend(load_requests(args.requests))
        except (OSError, RequestError) as exc:
            parser.error(str(exc))
    high_risk = sum(1 for request in requests if request.risk == "high")
    findings = validation_findings(build.issues, str(args.policy))
    findings.extend(
        evaluate(build.policy, tuple(requests), args.min_coverage, str(args.policy))
    )
    if args.format == "text":
        report = render_text(findings, str(args.policy), len(requests), high_risk)
    elif args.format == "json":
        report = render_json(findings, str(args.policy), len(requests), high_risk)
    else:
        report = render_sarif(findings, str(args.policy), len(requests), high_risk)
    _emit(parser, report, args.output)
    threshold = {"error": 2, "warning": 1, "note": 0}.get(args.fail_on)
    if threshold is None:
        return 0
    blocking = [item for item in findings if SEVERITY_ORDER[item.severity] >= threshold]
    return 1 if blocking else 0


def _run_explain(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    build = _read_policy(parser, args.policy)
    try:
        request = parse_request(
            {
                "method": args.method,
                "path": args.path,
                "user": args.user,
                "groups": args.groups,
            },
            source="cli",
        )
    except RequestError as exc:
        parser.error(str(exc))
    decision = decide(build.policy, request)
    sys.stdout.write(render_decision(decision, args.format == "json"))
    return 0


def _run_forge(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.limit < 1:
        parser.error("--limit must be at least 1")
    build = _read_policy(parser, args.policy)
    bypasses = forge_bypasses(build.policy, args.limit)
    if args.format == "json":
        payload = {
            "attribution": ATTRIBUTION,
            "tool": APP_NAME,
            "version": VERSION,
            "policy": str(args.policy),
            "count": len(bypasses),
            "bypasses": [item.as_dict() for item in bypasses],
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return 0
    lines = [f"{APP_NAME} {VERSION} — {ATTRIBUTION}", f"Bypass witnesses: {len(bypasses)}"]
    for index, item in enumerate(bypasses, start=1):
        lines.append(
            f"[{index}] {item.tag}: {item.method} {item.path} user={item.user} "
            f"level={item.level} rule={item.rule}"
        )
        lines.append(f"    reason: {item.reason}")
    lines.append(f"Attribution: {ATTRIBUTION}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point returning a deterministic process exit code."""
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return _run_check(args, parser)
    if args.command == "explain":
        return _run_explain(args, parser)
    if args.command == "forge":
        return _run_forge(args, parser)
    parser.error("unknown command")
    return 2

# Baysöz Labs <baysozlabs@proton.me>

# baysoz-auditlattice

Offline Kubernetes audit-policy coverage, shadowing and sensitive-data leakage oracle with
deterministic SARIF 2.1.0 CI gates.

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-auditlattice/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-auditlattice/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Ruff](https://img.shields.io/badge/lint-ruff%20E%2FF%2FW%2FS%2FB-orange.svg)](https://docs.astral.sh/ruff/)
[![Semgrep](https://img.shields.io/badge/security-semgrep%20p%2Fdefault-purple.svg)](https://semgrep.dev/)

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.

## Why

An `audit.k8s.io/v1` policy can silently drop every secret read, or over-collect whole
request bodies into Loki/SIEM retention. `baysoz-auditlattice` evaluates real
first-match-wins semantics against an adversarial request corpus **offline**, before the
policy reaches a cluster, and emits deterministic CI findings with concrete witnesses.

## Install

```bash
uv venv
uv pip install -e .
uv run baysoz-auditlattice --version
```

Runtime dependency: PyYAML. No services, databases, agents or local models.

## Quickstart

Write `policy.yaml`:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
  - level: None
    users: ["system:kube-proxy"]
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps", "pods", "serviceaccounts", "nodes"]
      - group: "rbac.authorization.k8s.io"
        resources: ["rolebindings", "clusterrolebindings"]
      - group: "apiextensions.k8s.io"
        resources: ["customresourcedefinitions"]
  - level: Metadata
    nonResourceURLs: ["/metrics"]
  - level: None
```

Then gate it:

```bash
uv run baysoz-auditlattice check --policy policy.yaml --min-coverage 1.0
```

## Real CLI output

```console
$ uv run baysoz-auditlattice --version
baysoz-auditlattice 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

$ uv run baysoz-auditlattice check --policy policy.yaml --min-coverage 1.0
baysoz-auditlattice 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
Policy: policy.yaml
Requests evaluated: 14 (high-risk: 10)
Findings: 0 (error: 0, warning: 0)
------------------------------------------------------------------------
No findings. Audit policy conformance verified.
------------------------------------------------------------------------
Gate: PASS — Baysöz Labs <baysozlabs@proton.me>

$ uv run baysoz-auditlattice forge --policy policy.yaml --limit 3
baysoz-auditlattice 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
Bypass witnesses: 3
[1] token-mint: POST /api/v1/namespaces/default/serviceaccounts/deployer/token user=deploy-bot level=Metadata rule=#2
    reason: built-in high-risk probe is under-logged; level Metadata is below RequestResponse
[2] impersonated-secret: GET /api/v1/namespaces/kube-system/secrets/bootstrap-token user=gateway level=Metadata rule=#2
    reason: built-in high-risk probe is under-logged; level Metadata is below RequestResponse
[3] pod-attach: GET /api/v1/namespaces/production/pods/api-7/attach user=oncall-engineer level=Metadata rule=#2
    reason: built-in high-risk probe is under-logged; level Metadata is below RequestResponse
Attribution: Baysöz Labs <baysozlabs@proton.me>
```

A deliberately weak policy fails with a witness for every unlogged probe:

```console
$ uv run baysoz-auditlattice check --policy weak.yaml
baysoz-auditlattice 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
Policy: weak.yaml
Requests evaluated: 14 (high-risk: 10)
Findings: 11 (error: 11, warning: 0)
------------------------------------------------------------------------
[ERROR] AL011 uncovered-high-risk-request
  crd-write is unlogged: PATCH /apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com [user=cluster-admin]
  source: weak.yaml
  witness: method=PATCH path=/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com probe=crd-write user=cluster-admin
[ERROR] AL011 uncovered-high-risk-request
  secret-read is unlogged: GET /api/v1/namespaces/production/secrets/app-credentials [user=deploy-bot]
  source: weak.yaml
  witness: method=GET path=/api/v1/namespaces/production/secrets/app-credentials probe=secret-read user=deploy-bot
[ERROR] AL020 sensitive-request-body-logged line 8
  rule #2 records request bodies for sensitive target 'configmaps'
  source: weak.yaml
  witness: level=RequestResponse probe=/api/v1/namespaces/default/configmaps/body-probe target=configmaps
------------------------------------------------------------------------
Gate: FAIL — Baysöz Labs <baysozlabs@proton.me>
```

The weak-policy run above is an exact excerpt of the failing lines; all 11 findings are
emitted in order. Use `--format json` or `--format sarif` for machine consumption.

## Commands

| Command | Purpose |
| --- | --- |
| `check --policy P [--requests R.jsonl] [--corpus builtin\|none] [--min-coverage F] [--fail-on error\|warning\|note\|never] [--format text\|json\|sarif] [--output F]` | Evaluate policy; exit 0 pass, 1 gate failure, 2 input error. |
| `explain --policy P --path /api/v1/... --method GET --user alice [--groups sre] [--format text\|json]` | Show the exact selected rule and level for one request. |
| `forge --policy P [--limit N] [--format text\|json]` | Forge bounded adversarial bypass witnesses from policy selectors. |

Optional JSONL corpus records:

```json
{"method":"GET","path":"/api/v1/namespaces/prod/secrets/db","user":"intruder","groups":["devs"]}
```

Non-canonical paths (`..`, encoded delimiters, duplicate separators) are rejected rather
than guessed.

## Findings

| ID | Severity | Meaning |
| --- | --- | --- |
| AL001–AL007 | ERROR/WARNING | Invalid API version, kind, level, stage, missing rules, unknown fields, malformed YAML. |
| AL010 | WARNING | Rule shadowed by an earlier rule, or unreachable behind a universal rule. |
| AL011 | ERROR | High-risk request is logged at `None`. |
| AL012 | ERROR | High-risk logging coverage below `--min-coverage`. |
| AL020 | ERROR | Reached rule records request bodies for secrets/configmaps/tokens/exec/proxy. |
| AL030 | ERROR | Every audit stage is omitted. |
| AL031 | WARNING | Duplicate rule. |

## Architecture

```text
policy YAML ──> policy.py ──> Policy + issues
requests ─────> http.py ────> Request[]
                     │
                     v
              engine.py (first match wins)
                     │
        ┌────────────┼──────────────┐
        v            v              v
   checks.py    forge.py       explain CLI
     findings     bypasses       decision
        └────────────┬──────────────┘
                     v
      reporting.py: text / JSON / SARIF 2.1.0
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for semantics and
[docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md) for ecosystem justification.

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Attribution

Baysöz Labs <baysozlabs@proton.me>

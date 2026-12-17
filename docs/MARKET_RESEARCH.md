# Baysöz Labs <baysozlabs@proton.me>

# Market Research

Project: `baysoz-auditlattice`
Author: Baysöz Labs <baysozlabs@proton.me>
Research date: 2026-12-17

## 1. Method

Two evidence sources were used:

1. The 100-project inventory at `/home/runner/work/_temp/existing-repos.json` was parsed
   in full to exclude redundant ideas.
2. Live GitHub signal was mined with `gh search repos`, `gh search issues` and repository
   metadata lookups (`gh api repos/<owner>/<repo>`), targeting audit policy, audit-log
   observability, and adjacent context-propagation pain.

Representative commands executed:

```bash
gh search repos "kubernetes audit" --sort stars --limit 12
gh search issues "audit policy" "kube-apiserver" is:issue --limit 12
gh search issues "audit policy" repo:kubernetes/kubernetes is:issue
gh api repos/kubernetes/kubernetes --jq '.stargazers_count'
```

## 2. Adopted ecosystem signal (high-star anchors)

| Repository | Stars | Relevance |
| --- | ---: | --- |
| `kubernetes/kubernetes` | 127,758 | Defines `audit.k8s.io/v1`; upstream audit issues show real operational failure modes. |
| `grafana/grafana` | 78,587 | Audit logs are commonly shipped into Loki/Grafana; bad policy = blind or noisy dashboards. |
| `kubernetes-sigs/kubespray` | 18,900 | Production cluster installs expose audit policy as configurable flags. |
| `prowler-cloud/prowler` | 15,473 | Coverage analysis for Kubernetes controls is an established product category. |
| `falcosecurity/falco` | 9,706 | Runtime security depends on complete API audit trails. |
| `liggitt/audit2rbac` | 1,112 | Demonstrated demand for tooling that derives meaning from audit logs; it does **not** validate policy coverage. |

## 3. Live pain points (open or recent issues)

- `kubernetes/kubernetes#120677` — "Test Audit policy using original (non-impersonated)
  user for filtering": selector interpretation is subtle and easy to get wrong.
- `kubernetes/kubernetes#111208` (closed) — API server continues running after its audit
  log path is deleted, silently losing audit events.
- `kubernetes/kubernetes#123029` (closed) — sensitive information appearing in log files;
  directly motivates detecting `RequestResponse` rules on secrets/configmaps.
- `kubermatic/kubermatic#16776` — "Admin defined audit policy presets selectable per
  cluster": many clusters share policies, so pre-flight validation must be cheap and
  deterministic.
- `shikanime-labs/machines#1850` — "RKE2 apiserver audit policy drops every event
  (level: None)": exactly the silent blind spot AL011 detects.
- `shikanime-labs/machines#2020` — "audit policy: the secrets, token and RBAC rule never
  fires": exactly the shadowed/unreachable-rule class AL010 detects.
- `kubernetes-sigs/headlamp#7005` — audit-log viewer work confirms demand for
  human-readable audit investigation.
- `apache/cloudstack#14782` — enabling an audit policy at cluster creation time without
  pre-flight validation is an operational hazard.

These are not cosmetic requests: they describe silent loss of forensic evidence,
over-collection of sensitive payloads, and rules that never fire.

## 4. Gap analysis against the existing Baysöz Labs portfolio

The existing 100 repositories already cover Prometheus/OpenMetrics metric contracts,
OTLP traces/logs/profiles, sampling, semantic conventions, RBAC/IAM path analysis,
admission policies, GitHub Actions and many CI gates. Relevant neighbours are:

- `baysoz-rbacpaths` — evaluates Kubernetes RBAC escalation paths, **not** audit policy.
- `baysoz-admissioncel` — validates CEL admission policies, **not** audit telemetry rules.
- `baysoz-alertpath-oracle` — Alertmanager route semantics, **not** API audit selection.
- `baysoz-telemleak` — scans telemetry payloads for leaks, **not** audit policy level choice.
- `baysoz-tracecontinuity` — W3C trace propagation, **not** Kubernetes audit documents.

No existing project parses `audit.k8s.io/v1`, evaluates first-match-wins rules against a
request corpus, detects shadowed rules, or emits SARIF gates for audit coverage. This is
a distinct, non-trivial systems-observability concern.

## 5. Why this is genuinely needed in 2026–2027

- Regulated clusters increasingly require provable API audit coverage; "we think the
  policy logs secrets" is not evidence.
- Platform teams templating audit policies across fleets need a deterministic pre-merge
  gate that does not require a live cluster.
- Over-logging `RequestResponse` on secrets creates a second-order breach surface in
  Loki/SIEM retention; under-logging destroys incident evidence. Both are caught before
  deployment.
- The tooling is offline and cheap: Python 3.13 + PyYAML, no services and no models, so it
  fits CI on every pull request.

## 6. Product decision

Implement `baysoz-auditlattice`: a Python 3.13+ CLI/library with a strict policy loader,
real first-match-wins evaluation, adversarial corpus, witness forging, coverage scoring,
and deterministic text/JSON/SARIF 2.1.0 output. Reject trivial one-off scripts; the
value is in the semantic engine and reproducible witnesses.

Attribution: Baysöz Labs <baysozlabs@proton.me>

# Baysöz Labs <baysozlabs@proton.me>

# Changelog

All notable changes to `baysoz-auditlattice` are documented here.
Maintained by Baysöz Labs <baysozlabs@proton.me>.

## [0.1.0] - 2026-12-17

### Added

- Strict `audit.k8s.io/v1` policy loader with field, level, stage and YAML validation
  (AL001–AL007) and source line attribution.
- First-match-wins evaluation engine with wildcard, resource, subresource, namespace,
  user, group, verb and non-resource URL selectors.
- Built-in adversarial corpus of 14 Kubernetes API requests covering secrets, token
  minting, exec/attach, node proxy, RBAC, CRD writes, impersonation and metrics.
- Deterministic findings for uncovered high-risk requests (AL011), coverage thresholds
  (AL012), sensitive request-body logging (AL020), shadowed or unreachable rules (AL010),
  all-stages-omitted (AL030) and duplicate rules (AL031).
- Bounded adversarial witness forging derived from user, group, namespace and verb
  selectors, plus an `explain` command for one-shot decisions.
- Text, JSON and SARIF 2.1.0 reporters with stable ordering and CI exit codes.
- Quality gates: pytest, Ruff (E/F/W/S/B) and Semgrep default ruleset.

Attribution: Baysöz Labs <baysozlabs@proton.me>

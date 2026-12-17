# Baysöz Labs <baysozlabs@proton.me>

# Architecture

Project: `baysoz-auditlattice`
Author: Baysöz Labs <baysozlabs@proton.me>

## 1. System shape

```
audit.k8s.io/v1 YAML ──> policy.py ──> Policy + ValidationIssue[]
JSONL requests / builtin ─> http.py ──> Request[]
                                  │
                                  v
                             engine.py (first match wins)
                                  │
                  ┌───────────────┼────────────────┐
                  v               v                v
             checks.py        forge.py         explain (CLI)
              findings        bypasses          decision
                  └───────────────┬────────────────┘
                                  v
                         reporting.py: text / JSON / SARIF 2.1.0
```

There are no services, sockets, databases or model calls. The tool is a deterministic
function of its inputs.

## 2. Modules

- `model.py` — immutable `Policy`, `Rule`, `ResourceSelector`, `Request`, `Decision`,
  `Finding` primitives and the finding catalog constants.
- `policy.py` — strict YAML loader. Uses `yaml.safe_load`, rejects unknown fields,
  invalid levels/stages and malformed rule shapes, and recovers source line numbers via
  `yaml.compose` node marks.
- `http.py` — Kubernetes URL canonicalization. Distinguishes core (`/api/v1`) from
  grouped (`/apis/<group>/<version>`) and non-resource paths; derives resource, subresource,
  namespace, name and audit verb from HTTP method; rejects traversal and encoded slashes.
- `engine.py` — wildcard matcher limited to `*`, selector conjunction, first-match-wins
  decision, implicit default `level: None`.
- `corpus.py` — 14 adversarial probes plus JSONL corpus loader.
- `checks.py` — stable finding catalog AL001–AL031 with witnesses and severities.
- `forge.py` — bounded mutation of probes based on actual policy selectors (user, group,
  namespace, verb), producing requests that fall through to weaker levels.
- `reporting.py` — deterministic text, JSON and SARIF 2.1.0 serialization.
- `cli.py` — `check`, `explain`, `forge`; exit 0 pass, 1 gate failure, 2 input error.

## 3. Semantic decisions

1. Rules are evaluated in document order; the first matching rule wins.
2. A rule matches only when *every* declared selector matches. Resource and non-resource
   selectors are ORed within a rule; a rule with neither matches all requests.
3. `*` is the only wildcard. `?`, `[]` and brace forms are treated literally, avoiding
   `fnmatch` over-matching.
4. Missing audit policy rules mean all requests are unlogged (default `None`).
5. For upgrade-style subresources (`exec`, `attach`, `portforward`, `proxy`) the derived
   verb is `create`; explicit `verb` in a corpus record overrides derivation.
6. A universal `level: None` rule at the end of the document is an intentional catch-all
   and is not reported as shadowed; a universal rule followed by other rules is reported
   as making them unreachable.
7. Sensitive-body findings (AL020) are emitted only when the rule is actually *reached*
   by a concrete synthetic probe, so reports never claim unreachable exposures.

## 4. Determinism and CI contract

- Findings are sorted by rule ID, source line and message; witnesses are sorted key/value
  pairs; JSON uses sorted keys. No timestamps or random IDs.
- SARIF 2.1.0 includes every catalog rule, driver organization attribution and concrete
  `artifactLocation`/`startLine` regions.
- `--fail-on` selects the minimum blocking severity; `--min-coverage` adds an explicit
  high-risk logging threshold. `--fail-on never` still emits the full report.

## 5. Threat model

- Untrusted policy YAML: parsed with safe loader; unknown keys become warnings; invalid
  documents never execute code.
- Untrusted request corpora: JSON only; malformed or non-canonical paths are rejected.
- Report injection: witness values are emitted as plain strings in structured fields;
  control characters from input paths would be visible but are never executed.
- Secret handling: request bodies are neither read nor stored; witnesses contain only
  method, path, user and level.

## 6. Extension points

Additional probe families can be added to `corpus.ADVERSARIAL_PROBES`; additional catalog
entries require a matching title/severity in `checks.CATALOG` and a reporter test.

Attribution: Baysöz Labs <baysozlabs@proton.me>

# Baysöz Labs <baysozlabs@proton.me>

# Plan

Owner: Baysöz Labs <baysozlabs@proton.me>
Project: `baysoz-auditlattice` — offline Kubernetes audit-policy conformance oracle.

## Phase 1 — Market validation (complete)

- Inspected 100 existing Baysöz Labs repositories to exclude redundant utilities.
- Mined live GitHub repositories and issues for audit-policy coverage, shadowing,
  sensitive audit data and policy-preset pain points.
- Confirmed no existing project evaluates `audit.k8s.io/v1` rules against an adversarial
  API request corpus with deterministic SARIF CI gates.

## Phase 2 — Core engine (complete)

- Normalized data model for policies, rules, selectors and canonical requests.
- Strict YAML loader that reports typos instead of silently ignoring them.
- First-match-wins evaluator with explicit wildcard semantics (no `fnmatch` surprises).
- HTTP path canonicalization with traversal and encoded-delimiter rejection.

## Phase 3 — Conformance and adversarial coverage (complete)

- Stable finding catalog with severities, witnesses and source lines.
- 14-probe built-in corpus plus optional JSONL corpora.
- Selector-aware witness forging and one-shot `explain`.

## Phase 4 — Quality gates (complete)

- `uv venv`, `uv pip install -e .`, pytest, Ruff E/F/W/S/B, Semgrep p/default.
- Zero-finding requirement enforced before release.

## Phase 5 — Supreme Grand Jury Tribunal (complete)

- Executed the installed CLI against adversarial corpora, shadowed and weak policies.
- Cross-checked all 11 findings and all 10 forged witnesses against the decision engine.
- Unanimous PASS across correctness, determinism, attribution and implementation completeness.

## Phase 6 — Publication

- Public repository under `yazilimbaysoz-svg` with description and topics.
- Emit the factory result descriptor without touching unrelated files.

## Non-goals

No API-server connection, no heavy services, no local LLM, no telemetry egress.

Attribution: Baysöz Labs <baysozlabs@proton.me>

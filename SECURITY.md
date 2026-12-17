# Baysöz Labs <baysozlabs@proton.me>

# Security Policy

Project: baysoz-auditlattice — offline Kubernetes audit-policy conformance oracle.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting vulnerabilities

Report security issues privately to **baysozlabs@proton.me**. Include a minimal
reproducing policy, request corpus, affected version, and impact assessment. Do not
open a public issue for exploitable defects.

## Security properties

- The tool is fully offline: it never contacts a Kubernetes API server, sends telemetry,
  or executes policy content. Policy documents are read with `yaml.safe_load`.
- Request corpora are parsed as JSON and normalized; traversal, encoded delimiters,
  duplicate separators and unknown path prefixes are rejected rather than guessed.
- No secrets are logged by the tool itself. Witnesses contain paths and usernames only;
  request bodies are never read or emitted.
- Findings are deterministic and content-addressed by rule ID, location and witness,
  making CI verdicts reproducible.
- Dependencies are limited to PyYAML at runtime. No services, agents, local models or
  heavyweight frameworks are used.

## Out of scope

This project validates policy *intent* and request-level coverage; it does not verify
runtime audit backend durability, SIEM ingestion, or admission enforcement. Those
belong to deployment-level controls.

Attribution: Baysöz Labs <baysozlabs@proton.me>

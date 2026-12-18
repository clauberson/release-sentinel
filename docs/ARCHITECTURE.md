# Architecture and threat model

## Current foundation

Verify the SHA-256 of an explicitly supplied local artifact against a caller-supplied trusted digest, check every entry of a documented SHA256SUMS subset beneath an explicitly provided artifact root, diff two documented SPDX/CycloneDX JSON inventories, or consume recorded signature/provenance evidence under an explicitly configured trust root. A policy mode evaluates required checks and prints a traceable JSON or Markdown report, and mocked vulnerability findings can be evaluated under explicit freshness and severity policy. Stream files, report pass/fail/unknown, and exit nonzero on failure.

```mermaid
flowchart LR
    A[Artifact and trusted digest] --> B[Validate expected digest]
    B --> C[Stream SHA-256]
    C --> D[Compare]
    D --> E[Report and exit status]
```

## Trust boundaries

- Input is explicitly selected by the operator and treated as untrusted data.
- The shipped CLI operates locally with no network calls or subprocesses; [ADR-002](ADR-002-verification-adapters.md) explicitly approves a future opt-in exception for named verifier binaries.
- Output is evidence limited to supported checks; unknown facts must not be interpreted as safe.
- Run against authorized input in a least-privilege environment. Protect reports and avoid concurrent mutations of input files during analysis.

## Evidence status and exit contract

Results are versioned (`schema_version: 1`). Checks report `pass`, `fail` or `unknown`; the CLI maps these to exit codes `0`, `1` and `2` respectively, with a fail-closed default for any unrecognized status. `unknown` means no conclusion was reached and can never be treated as a pass. See the [evidence schema](EVIDENCE_SCHEMA.md) for the field list, evidence references, trust assumptions, exit codes and failure paths.

## Checksum manifests

The optional `--manifest`/`--root` mode parses a strict SHA256SUMS subset and constrains every relative path to the supplied root. Malformed, duplicate, absolute, traversal and symlink paths are rejected before any check runs; see the [checksum manifest](CHECKSUM_MANIFEST.md) for the accepted syntax, result shape and limitations.

## SBOM inventories

The optional `--sbom-before`/`--sbom-after` mode normalizes supported SPDX and CycloneDX JSON versions to a common identity model and reports added, removed and changed components deterministically. Unsupported or ambiguous documents fail closed before any diff is emitted; see [SBOM inventory](SBOM_INVENTORY.md).

## Verification adapters

The optional `--evidence`/`--trust-root` mode validates recorded verification evidence from established tools without running cryptography or collecting keys. Trust roots and tool versions are explicit; malformed evidence, mismatches and unsupported versions fail closed. See [ADR-002](ADR-002-verification-adapters.md) for the adapter boundary and non-goals.

## Required evidence policy

The optional `--policy` mode runs declared checksum, manifest, SBOM and evidence checks, records each decision with its evidence paths, and prints a deterministic JSON or Markdown report to stdout. Unknown or failed required checks block approval; the tool never writes files or mutates a release. See [evidence policy](EVIDENCE_POLICY.md).

## Vulnerability scanner boundaries

The optional mocked-results mode applies explicit database-freshness and severity policy to findings from pinned scanner versions. Stale databases and unknown severities fail closed; a `pass` is not a vulnerability-free claim. See [vulnerability scanners](VULNERABILITY_SCANNERS.md).

## Known limitations

A matching digest proves only byte equality with the supplied reference, not authenticity, provenance or freedom from vulnerabilities. The demo derives a digest locally for demonstration only; real verification requires an independently trusted reference.

## ADR-001: initial implementation

Use Python 3.11+ and the standard library for a small, inspectable foundation and reproducible tests. Defer new dependencies until their security, licensing and maintenance impact has been evaluated. The implementation language is a starting decision, not a restriction on future architecture.

## ADR-002: verification adapters

Delegate signature and provenance checks to established tools under explicitly configured trust roots and pinned versions; never implement cryptography or collect keys. The shipped code consumes recorded evidence only. See the [full ADR](ADR-002-verification-adapters.md).

## Future design

Review the [roadmap](ROADMAP.md). Future integrations require explicit trust assumptions, fixture-driven tests and documented non-goals.

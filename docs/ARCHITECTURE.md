# Architecture and threat model

## Current foundation

Verify the SHA-256 of an explicitly supplied local artifact against a caller-supplied trusted digest. Stream the file, report match or mismatch, and exit nonzero on failure.

```mermaid
flowchart LR
    A[Artifact and trusted digest] --> B[Validate expected digest]
    B --> C[Stream SHA-256]
    C --> D[Compare]
    D --> E[Report and exit status]
```

## Trust boundaries

- Input is explicitly selected by the operator and treated as untrusted data.
- The CLI operates locally; no network calls or subprocesses are needed by the analysis.
- Output is evidence limited to supported checks; unknown facts must not be interpreted as safe.
- Run against authorized input in a least-privilege environment. Protect reports and avoid concurrent mutations of input files during analysis.

## Evidence status and exit contract

Results are versioned (`schema_version: 1`). Checks report `pass`, `fail` or `unknown`; the CLI maps these to exit codes `0`, `1` and `2` respectively, with a fail-closed default for any unrecognized status. `unknown` means no conclusion was reached and can never be treated as a pass. See the [evidence schema](EVIDENCE_SCHEMA.md) for the field list, evidence references, trust assumptions, exit codes and failure paths.

## Known limitations

A matching digest proves only byte equality with the supplied reference, not authenticity, provenance or freedom from vulnerabilities. The demo derives a digest locally for demonstration only; real verification requires an independently trusted reference.

## ADR-001: initial implementation

Use Python 3.11+ and the standard library for a small, inspectable foundation and reproducible tests. Defer new dependencies until their security, licensing and maintenance impact has been evaluated. The implementation language is a starting decision, not a restriction on future architecture.

## Future design

Review the [roadmap](ROADMAP.md). Future integrations require explicit trust assumptions, fixture-driven tests and documented non-goals.

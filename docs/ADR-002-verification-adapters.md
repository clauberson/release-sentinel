# ADR-002: Signature and provenance verification adapters

- Status: proposed design; the recorded-evidence contract is implemented, no live verifier is shipped.
- Date: 2026-12-18
- Related: [ADR-001](ARCHITECTURE.md#adr-001-initial-implementation), [evidence schema](EVIDENCE_SCHEMA.md), issue #5.

## Context

Release integrity needs signature and provenance evidence, but this project must not implement cryptography itself. Cryptographic verification is delegated to established tools whose security posture, licensing and maintenance are evaluated independently. A verifier is only meaningful when its trust root is explicit: an implicit or ambient trust store would turn a passing result into an untraceable claim.

## Decision

### Adapter boundary

An adapter is a thin wrapper around one named external verifier. It supplies an explicitly configured trust root, captures the tool's recorded result, and maps it to the `pass`/`fail`/`unknown` evidence model. The adapter never parses signatures, keys or certificates itself and never generates key material.

The shipped implementation consumes **recorded evidence files** produced by a verifier out of band. It does not spawn verifier binaries and makes no network calls. Live adapters are an explicit future exception: they may spawn only the configured verifier binary, and only when the operator opts in with a trust root. That exception is approved by this ADR but is not exercised by the current CLI.

### Trust roots

| Tool | Purpose | Explicit trust root | Key material collected |
| --- | --- | --- | --- |
| `cosign` | Blob/signature verification | Certificate identity, OIDC issuer and (optionally) a Rekor URL | None; no private keys |
| `gh` (`attestation verify`) | GitHub artifact attestations | Owner/repository and expected signer repository | None |
| `gpgv` | Detached signature verification | Explicit public keyring path | None; no private keys |
| `slsa-verifier` | SLSA provenance | Source repository and build workflow identity | None |

A configured trust root is an exact string compared with the one recorded in the evidence. A mismatch is `unknown`, never a pass. Ambient defaults, environment-derived identities and "any key in the store" are out of scope.

### Tool versioning

Each adapter declares an explicit set of supported tool versions. Evidence must record the exact tool name and version; a version outside that set is `unknown`. Adding a version requires updating this ADR, the supported-version table and a fixture — a tool upgrade on the host never silently changes verification semantics.

### Evidence contract

Recorded evidence is a strict JSON object (see `docs/ADR-002-verification-adapters.md` fixtures in `tests/fixtures/`):

| Field | Rule |
| --- | --- |
| `evidence_schema` | integer `1` |
| `tool` | one of the tools above |
| `tool_version` | a version listed for that tool |
| `trust_root` | non-empty string, must equal the configured root |
| `verification` | `verified`, `failed` or `error` |
| `subject_sha256` | exactly 64 hex characters |
| `attestation_ref` | non-empty reference string; no key material |
| `generated_at` | optional timestamp, informational only |

Unknown fields are rejected. Any value containing PEM key markers is rejected — this tool never collects keys. `verified` maps to `pass`, `failed` to `fail`, and `error` to `unknown`: a tool error is never conflated with a verification failure.

### Failure paths

Missing evidence file, unreadable evidence, malformed JSON, unsupported tool/version, trust-root mismatch, invalid digest, unexpected fields and embedded key material all produce `error:` on stderr, empty stdout and exit `2`. Exit codes otherwise follow the [evidence schema](EVIDENCE_SCHEMA.md): `pass` → `0`, `fail` → `1`, `unknown` → `2`.

## Non-goals

- No custom cryptography, key generation, key storage or certificate parsing.
- No implicit trust, no ambient keyrings, no "trust on first use".
- No network calls or subprocesses in the shipped CLI.
- No claim that a `pass` means an artifact is authentic, vulnerability-free or produced by a trusted build — only that the named verifier recorded the stated result under the configured trust root.

## Consequences

The core CLI stays read-only and offline. Adapters are auditable by inspection: the trust root and tool version are explicit inputs and appear in the result. Supporting a new tool requires an ADR change and fixtures rather than code-only trust decisions. Recorded evidence can be replayed deterministically in CI without calling external services.

## Security boundary

Fixtures are synthetic and contain no secrets, private keys or confidential data. Operators must supply authorized evidence only. Inputs are read-only. Reports inherit the evidence schema's limitation: they are evidence about a check, not a security guarantee.

# Evidence schema and fail-closed exit contract

Status: experimental and informational for schema version 1. This document defines the result shape and exit behavior of the checks available today. Planned checks must conform before they are presented as available.

## Result object (schema_version 1)

A successful analysis prints one JSON object to stdout, with sorted keys:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Version of this result shape; currently `1`. |
| `status` | string | Concrete result of the supported check: `match` or `mismatch`. |
| `expected_sha256` | string | Lowercase, 64-hex trusted digest supplied by the caller via `--sha256`. |
| `actual_sha256` | string | Lowercase SHA-256 computed by streaming the artifact. |

An error produces no stdout JSON; a single `error:` line goes to stderr.

## Evidence status model

The abstract status of a check is `pass`, `fail` or `unknown`. The current single-check CLI maps them as follows:

| Abstract | Concrete | Meaning |
| --- | --- | --- |
| `pass` | `match` | Streamed bytes are equal to the caller's trusted reference. |
| `fail` | `mismatch` | Streamed bytes differ from the reference. |
| `unknown` | no result / error | Required evidence is absent, invalid, or the tool could not run. |

`unknown` is not a softer kind of `fail`: it means no conclusion was reached. Both `fail` and `unknown` block approval. A future check with a status outside `match`/`mismatch` is treated as `unknown`, never as `pass`.

## Evidence reference and trust assumptions

- Artifact reference: the path given as the positional argument; read-only, streamed, never modified.
- Algorithm: SHA-256, fixed by the tool; no algorithm negotiation.
- Trusted reference: only the digest passed in `--sha256`. The tool does not fetch, discover or attest to a reference.
- Trust assumption: the caller has independently obtained that digest from a trusted source. The tool cannot verify the provenance or freshness of the reference itself.
- Limitations: a `match` proves byte equality with the supplied reference only — not authenticity, provenance, signature validity, SBOM completeness or absence of vulnerabilities. No network calls, key material or external services are involved.

## Exit codes (fail-closed)

| Exit | Abstract status | Condition |
| --- | --- | --- |
| `0` | `pass` | All required checks explicitly returned `match`. |
| `1` | `fail` | A required check returned `mismatch`. |
| `2` | `unknown` | Required evidence missing or invalid, artifact unreadable, or tool error. |

Only an explicit, recognized `match` may exit `0`. The mapping lives in `exit_code()`: any status outside the recognized set — including an empty or future result — returns `2`. This is the fail-closed rule: absent or invalid required evidence cannot pass.

Failure paths:

| Input condition | Output | Exit |
| --- | --- | --- |
| `--sha256` omitted | argparse `error:` on stderr, empty stdout | `2` |
| Digest not exactly 64 hex characters | `error: invalid digest` on stderr | `2` |
| Artifact missing or unreadable | `error: unreadable artifact` on stderr | `2` |
| Digest differs from the computed digest | JSON with `status: mismatch` | `1` |

Tool errors and mismatches are deliberately distinct: an error yields no result object and exit `2`; a mismatch yields a result object and exit `1`.

## Schema version 2 (manifest results)

Manifest runs emit `schema_version: 2` with an overall `pass`/`fail`/`unknown` status and a `checks` array that applies the same status model per entry. Exit codes and the fail-closed rule are unchanged. See the [checksum manifest](CHECKSUM_MANIFEST.md) for the accepted subset, validation rules and limitations.

## Schema version 3 (SBOM inventory results)

SBOM comparisons emit `schema_version: 3` with an overall status and `before`/`after`/`diff` fields. `pass` means both documents parsed and the diff was produced — not that changes are safe or that either SBOM is complete or trustworthy. Unsupported, malformed or ambiguous SBOMs fail closed with exit `2`. See [SBOM inventory](SBOM_INVENTORY.md) for supported schemas and normalization rules.

## Schema version 4 (recorded verification evidence)

Verification adapters emit `schema_version: 4` with `tool`, `tool_version`, `trust_root`, `subject_sha256` and `attestation_ref`. `verified` → `pass`, `failed` → `fail`, `error` → `unknown`: a tool error is not a verification failure. Malformed evidence, unsupported tools/versions, trust-root mismatches and embedded key material fail closed with exit `2`. See [ADR-002](ADR-002-verification-adapters.md).

## Schema version 6 (policy results)

Policy results emit `schema_version: 6` with `policy`, an overall status and a `checks` array whose entries reference resolved evidence paths and embed the originating result or an error. `unknown` takes precedence over `fail`; neither can approve a release. See [evidence policy](EVIDENCE_POLICY.md).

## Schema version 7 (vulnerability scan results)

Scan results emit `schema_version: 7` with the scanner, pinned version, database metadata, explicit freshness/severity thresholds and sorted findings. `pass` does not mean the release is vulnerability-free; stale databases and unknown severities produce `unknown`. See [vulnerability scanner boundaries](VULNERABILITY_SCANNERS.md).

## Compatibility and non-goals

- Consumers must treat an unrecognized `schema_version` or `status` as `unknown` (blocking), never as a pass.
- This contract covers only the checksum check available today. It does not define signature, provenance, SBOM or policy evidence yet; those are roadmap items with their own ADRs and fixtures.
- No automatic release mutation, no vulnerability-free claim, no production security guarantee.

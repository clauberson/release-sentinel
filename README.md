# Release Sentinel

![Release Sentinel](assets/banner.svg)

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Roadmap](docs/ROADMAP.md) · [Architecture](docs/ARCHITECTURE.md) · [Evidence schema](docs/EVIDENCE_SCHEMA.md) · [Checksum manifests](docs/CHECKSUM_MANIFEST.md) · [SBOM inventories](docs/SBOM_INVENTORY.md) · [ADR-002](docs/ADR-002-verification-adapters.md) · [Evidence policy](docs/EVIDENCE_POLICY.md) · [Vulnerability scanners](docs/VULNERABILITY_SCANNERS.md)

[![CI](https://github.com/clauberson/release-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/clauberson/release-sentinel/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Status: experimental foundation — pre-release.** No production security guarantee.

Evidence-driven release integrity and software supply-chain verification tooling.

## Available today

Verify the SHA-256 of an explicitly supplied local artifact against a caller-supplied trusted digest, check every entry of a documented SHA256SUMS subset beneath an explicitly provided artifact root, diff two documented SPDX/CycloneDX JSON inventories, or consume recorded signature/provenance evidence under an explicitly configured trust root. A policy mode evaluates required checks and prints a traceable JSON or Markdown report; mocked vulnerability findings are evaluated under explicit freshness and severity policy. Stream files, report pass/fail/unknown, and exit nonzero on failure.

## Quick start

Requires Python 3.11+; no third-party runtime packages.

```sh
git clone https://github.com/clauberson/release-sentinel.git
cd release-sentinel
python3 -m release_sentinel examples/artifact.txt --sha256 $(sha256sum examples/artifact.txt | cut -d ' ' -f 1)
python3 -m unittest discover -s tests -v
```

To check a manifest, pass the artifact root explicitly:

```sh
python3 -m release_sentinel --manifest SHA256SUMS --root examples
```

To diff two SBOM inventories:

```sh
python3 -m release_sentinel --sbom-before old.spdx.json --sbom-after new.cyclonedx.json
```

To consume recorded verification evidence (no cryptography is run):

```sh
python3 -m release_sentinel --evidence evidence.json --trust-root 'oidc:issuer=https://accounts.example.com;identity=release@example.com'
```

To evaluate required checks and emit a CI report:

```sh
python3 -m release_sentinel --policy policy.json --format markdown > report.md
```

To evaluate mocked vulnerability findings under an explicit policy:

```sh
python3 -m release_sentinel --vuln-findings findings.json --max-db-age-hours 48 --blocking-severity high
```

Expected behavior: JSON with `schema_version`, `status`, `expected_sha256` and `actual_sha256`; exit `0` on pass (`match`), `1` on fail (`mismatch`), `2` on unknown (missing or invalid evidence, or tool error). See the [evidence schema](docs/EVIDENCE_SCHEMA.md) for the fail-closed contract.

## Architecture

```mermaid
flowchart LR
    A[Artifact and trusted digest] --> B[Validate expected digest]
    B --> C[Stream SHA-256]
    C --> D[Compare]
    D --> E[Report and exit status]
```

See [architecture and threat model](docs/ARCHITECTURE.md) for boundaries and assumptions.

## Limitations

A matching digest proves only byte equality with the supplied reference, not authenticity, provenance or freedom from vulnerabilities. The demo derives a digest locally for demonstration only; real verification requires an independently trusted reference.

## Roadmap and contributions

See [ROADMAP](docs/ROADMAP.md) and [GitHub issues](https://github.com/clauberson/release-sentinel/issues) for planned capabilities. Unimplemented features are not presented as available.

Read [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) and [CODE_OF_CONDUCT](CODE_OF_CONDUCT.md). Use authorized systems and synthetic examples; do not submit credentials or confidential source.

Licensed under [Apache-2.0](LICENSE).

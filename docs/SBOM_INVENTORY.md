# SBOM inventory normalization

Status: experimental. Compares two documented JSON SBOMs as inventories of component identities and versions. It is not a vulnerability, license or policy assessment.

## Invocation

```sh
python3 -m release_sentinel --sbom-before old.spdx.json --sbom-after new.cyclonedx.json
```

Both flags are required and cannot be combined with the artifact or manifest modes. Cross-format comparison is supported: both documents are normalized to the same identity model before diffing.

## Supported schemas

| Format | Version field | Supported versions |
| --- | --- | --- |
| SPDX JSON | `spdxVersion` | `SPDX-2.2`, `SPDX-2.3` |
| CycloneDX JSON | `specVersion` | `1.4`, `1.5`, `1.6` |

Anything else — including SPDX 3.x, XML, both version fields at once, or no recognized version field — is unsupported: `error:` on stderr, empty stdout, exit `2`.

## Normalization

- Identity: a PURL with its `@version` removed (`pkg:generic/alpha-lib@1.0.0` → `pkg:generic/alpha-lib`). Qualifiers and subpaths are not part of identity. Without a PURL, identity is `group/name` for CycloneDX or `name` for SPDX, casefolded.
- Version: the explicit `versionInfo` (SPDX) or `version` (CycloneDX), stripped. When absent, the `@version` from the PURL is used. Versions are compared as exact strings — no semver ordering or fuzzy matching.
- SPDX PURL source: an `externalRefs` entry whose `referenceCategory` is `PACKAGE-MANAGER` and `referenceType` is `purl`.
- Duplicate identities with the same version collapse; different versions for one identity make the document ambiguous and fail closed (exit `2`).
- Only top-level `packages`/`components` are read. Nested CycloneDX components and dependency graphs are out of scope.

## Result (schema_version 3)

| Field | Meaning |
| --- | --- |
| `schema_version` | `3` for SBOM diff results. |
| `status` | `pass` when both documents were parsed and the diff was produced. |
| `before` / `after` | `format`, `schema` and `components` count per document. |
| `diff` | `added`, `removed` and `changed` arrays, each sorted by normalized identity. |

Added/removed entries carry `id` and `version`; changed entries carry `id`, `before_version` and `after_version`.

`pass` means the analysis completed and says nothing about whether the changes are desirable or whether either SBOM is complete or trustworthy. There is no automatic release mutation. If either document is unsupported, malformed, ambiguous or unreadable, the status is `unknown` and exit is `2` with no JSON, following the [evidence contract](EVIDENCE_SCHEMA.md).

## Limitations

- No network calls, registry lookups, subprocesses, key material or file mutations; SBOMs are read-only inputs.
- The tool does not verify SBOM authenticity, signatures, completeness, license compliance, vulnerability databases or severity. A clean diff is not a vulnerability-free claim.
- Casefolding names without a PURL can merge components that an ecosystem treats as case-sensitive; PURLs are preferred when available.
- Golden fixtures in `tests/fixtures/` are synthetic and cover both formats plus cross-format comparison.

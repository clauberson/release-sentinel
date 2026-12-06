# Roadmap

All items below are planned, not released. Milestones are scope-based, not dated promises.

## 0.1.0 — Artifact integrity

- [ ] **Define evidence schema and fail-closed exit behavior** — Specify versioned check result with pass/fail/unknown, evidence reference and trust assumptions; distinguish tool errors from mismatches.
- [ ] **Add safe checksum manifest support** — Parse a documented SHA256SUMS subset; constrain relative paths to an explicitly provided artifact root; reject traversal, duplicate paths and ambiguous entries.
- [ ] **Add CI-ready synthetic release fixtures** — Provide valid, modified and missing artifacts with independently specified expected digests.

## 0.2.0 — Supply-chain evidence

- [ ] **Normalize SPDX and CycloneDX package inventories** — Read documented SBOM versions, normalize component identifiers and versions, report additions/removals/changes.
- [ ] **Integrate signature and provenance verifiers** — Design adapters around established verification tools and explicitly configured trust roots; do not implement custom cryptography.

## 0.3.0 — Policy and release preview

- [ ] **Implement required evidence policy and report** — Evaluate policy over checksum, SBOM and verification evidence; produce JSON and Markdown for CI.
- [ ] **Document vulnerability scanner integration boundaries** — Specify optional adapters for established SBOM/vulnerability scanners, database freshness and severity policy.

Release gates: passing CI, reviewed security boundaries, reproducible demo, updated changelog and honest limitations. No production readiness claim without evidence.

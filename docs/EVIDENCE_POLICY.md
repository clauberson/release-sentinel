# Required evidence policy and CI report

Status: experimental. Evaluates a declared set of required checks and produces a traceable report. It does not mutate a release.

## Invocation

```sh
python3 -m release_sentinel --policy policy.json
python3 -m release_sentinel --policy policy.json --format markdown > report.md
```

JSON (default) and Markdown are written to stdout; the tool never writes files. CI owns redirection. `--format` requires `--policy` and policy mode cannot be combined with other modes.

## Policy file

| Field | Rule |
| --- | --- |
| `policy_schema` | integer `1` |
| `name` | non-empty string |
| `required` | non-empty array of unique checks |

Each check has an `id`, a `kind` and exactly the fields required by that kind:

| Kind | Required fields |
| --- | --- |
| `sha256` | `artifact`, `expected_sha256` (64 hex) |
| `manifest` | `manifest`, `root` |
| `sbom` | `before`, `after` |
| `evidence` | `evidence`, `trust_root` |

Paths are resolved relative to the policy file's directory; absolute paths are also accepted. Unknown fields, duplicate ids, unsupported kinds and invalid values are rejected with `error:` on stderr, empty stdout and exit `2`.

## Evaluation and fail-closed rule

Checks run in policy order. Concrete statuses map to `pass`/`fail`/`unknown` (`match`/`pass` → `pass`, `mismatch`/`fail` → `fail`, anything else → `unknown`). A check whose inputs are unreadable, malformed or unsupported is recorded as `unknown` with an `error` field; the remaining checks still run.

Overall status uses precedence `unknown` > `fail` > `pass`. Exit codes follow the [evidence contract](EVIDENCE_SCHEMA.md): `pass` → `0`, `fail` → `1`, `unknown` → `2`. A required check that is unknown or failed never produces approval.

## Report (schema_version 6)

The JSON result contains `policy`, `status` and a `checks` array. Each check carries `id`, `kind`, `evidence_ref` (resolved input paths), `status` and either its original `result` or an `error`. This keeps every decision traceable to the evidence that produced it. The Markdown report has a header, an outcome line, one row per check and a closing statement that no release was created or modified. Both are deterministic for a given policy and inputs.

## Limitations

- The policy file is trusted operator input: it defines what is required. A check omitted from the policy is not evaluated, so the policy itself must be reviewed.
- No automatic release mutation, tagging, signing or publishing; no file writes of any kind.
- The tool does not assess vulnerability, license, authenticity or build provenance beyond the checks it delegates. A `pass` is evidence that the declared checks produced their stated results, not a security guarantee.
- Synthetic fixtures under `tests/fixtures/` exercise every kind plus malformed, failed and unknown paths.

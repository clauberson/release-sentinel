# Safe checksum manifest support

Status: experimental. This is a documented subset of SHA256SUMS, not a general coreutils parser.

## Invocation

```sh
python3 -m release_sentinel --manifest SHA256SUMS --root examples/artifacts
```

`--root` is required and explicitly defines the only directory entries may resolve within. `--manifest` cannot be combined with a positional artifact or `--sha256`; the single-artifact mode is unchanged.

## Accepted subset

- UTF-8 text.
- One entry per line: 64 hex characters, exactly two spaces, then a relative path.
- Blank lines and lines whose first non-space character is `#` are ignored.
- Paths use `/` separators, are relative, contain no `..` segments, no empty segments (`//`), no backslashes, no NUL bytes and no leading/trailing whitespace. `.` segments are normalized away, so `./a.bin` and `a.bin` identify the same entry.
- Hex digests are case-insensitive and normalized to lowercase.
- Any other syntax is malformed.

## Rejection rules (fail-closed)

The whole run fails with exit `2` and a single `error:` line on stderr (no JSON) when:

- a line is malformed or the manifest has no usable entries;
- a path is absolute, contains `..`, is duplicated after normalization (ambiguous), or uses an unsupported character or separator;
- a path component beneath the artifact root is a symbolic link;
- the root does not exist or is not a directory;
- the manifest cannot be read as UTF-8.

A per-entry unreadable artifact does not abort the run: that check is reported as `unknown` in JSON and the overall status becomes `unknown` (exit `2`).

## Result (schema_version 2)

| Field | Meaning |
| --- | --- |
| `schema_version` | `2` for manifest results. |
| `status` | Overall `pass`, `fail` or `unknown`. |
| `checks` | One object per manifest entry, in manifest order. |

Each check contains `artifact` (normalized relative path), `status` (`pass`/`fail`/`unknown`), `expected_sha256` and `actual_sha256` for completed checks, or `error` for an `unknown` check. Overall status uses the precedence `unknown` > `fail` > `pass`: one inconclusive check blocks the run. Exit codes reuse the [evidence contract](EVIDENCE_SCHEMA.md): `pass` → `0`, `fail` → `1`, `unknown` → `2`.

## Trust assumptions and limitations

- The manifest is untrusted input; only the explicitly supplied `--root` bounds resolution.
- No network, no subprocesses, no key material; files are opened read-only and never modified.
- Symlink components are rejected during validation. A concurrent swap between validation and opening remains a TOCTOU limitation in this local, cooperative-input model; avoid concurrent mutations of input files during analysis.
- A `pass` proves only that each listed file's bytes equal the digest written in the manifest. It does not prove the manifest itself is trustworthy, that all relevant artifacts are listed, or authenticity, provenance, signature validity or absence of vulnerabilities. Omitted files are not detected.
- GNU-style `*binary` markers, single-space separators, signatures and other formats are out of scope.

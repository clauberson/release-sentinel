"""Verify local artifacts against explicitly trusted SHA-256 digests."""
import argparse
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from policy_report import PolicyError, parse_policy, render_markdown
from sbom_inventory import UnsupportedSBOM, diff_inventories, parse_inventory
from verification_evidence import EvidenceError, verify_evidence
from vulnerability_scan import ScanError, evaluate_scan, parse_scan

SCHEMA_VERSION = 1
MANIFEST_SCHEMA_VERSION = 2
SBOM_SCHEMA_VERSION = 3
POLICY_SCHEMA_VERSION = 6
ABSTRACT_STATUS = {"match": "pass", "mismatch": "fail", "pass": "pass", "fail": "fail"}
# Only explicit, supported statuses may exit 0. A missing, malformed or
# future result fails closed as "unknown" (exit 2) instead of passing.
EXIT_CODES = {"match": 0, "mismatch": 1, "pass": 0, "fail": 1}
UNKNOWN_EXIT = 2
MANIFEST_LINE = re.compile(r"^([0-9a-fA-F]{64})  ([^ ].*)$")
UNSUPPORTED_PATH_CHARS = {"\x00", "\\"}


class ManifestError(ValueError):
    """The manifest cannot be parsed or validated safely."""


def verify(path, expected):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("expected exactly 64 hexadecimal characters")
    expected = expected.lower()
    with Path(path).open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    match = hmac.compare_digest(actual, expected)
    return {"schema_version": SCHEMA_VERSION,
            "status": "match" if match else "mismatch",
            "expected_sha256": expected, "actual_sha256": actual}


def exit_code(result):
    """Map a result to an exit code; absent or unknown evidence cannot pass."""
    return EXIT_CODES.get(result.get("status"), UNKNOWN_EXIT)


def parse_manifest(text):
    """Parse the documented SHA256SUMS subset into (digest, relative path) pairs."""
    entries = []
    seen = set()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = MANIFEST_LINE.fullmatch(line)
        if match is None:
            raise ManifestError(f"line {number}: malformed entry")
        digest, raw_path = match.groups()
        if raw_path != raw_path.strip() or "//" in raw_path:
            raise ManifestError(f"line {number}: unsupported path")
        if any(char in UNSUPPORTED_PATH_CHARS for char in raw_path):
            raise ManifestError(f"line {number}: unsupported path character")
        path = PurePosixPath(raw_path)
        if path.is_absolute() or not path.parts or any(part == ".." for part in path.parts):
            raise ManifestError(f"line {number}: path must be a relative file path without '..'")
        name = str(path)
        if name in seen:
            raise ManifestError(f"line {number}: duplicate path {name}")
        seen.add(name)
        entries.append((digest.lower(), path))
    if not entries:
        raise ManifestError("manifest contains no usable entries")
    return entries


def verify_manifest(manifest_path, root):
    """Check every manifest entry beneath an explicitly provided artifact root."""
    entries = parse_manifest(Path(manifest_path).read_text(encoding="utf-8"))
    base = Path(root).resolve(strict=True)
    if not base.is_dir():
        raise ManifestError("artifact root is not a directory")
    checks = []
    for digest, relative in entries:
        parts = relative.parts
        if any(base.joinpath(*parts[:index + 1]).is_symlink()
               for index in range(len(parts))):
            raise ManifestError(f"symlink in artifact path: {relative}")
        candidate = base.joinpath(*parts)
        check = {"artifact": str(relative)}
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            check.update(status="unknown", error="unreadable artifact")
            checks.append(check)
            continue
        if not resolved.is_relative_to(base):
            raise ManifestError(f"path escapes artifact root: {relative}")
        try:
            with candidate.open("rb") as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
        except OSError:
            check.update(status="unknown", error="unreadable artifact")
            checks.append(check)
            continue
        check.update(status="pass" if hmac.compare_digest(actual, digest) else "fail",
                     expected_sha256=digest, actual_sha256=actual)
        checks.append(check)
    if any(check["status"] == "unknown" for check in checks):
        status = "unknown"
    elif any(check["status"] == "fail" for check in checks):
        status = "fail"
    else:
        status = "pass"
    return {"schema_version": MANIFEST_SCHEMA_VERSION, "status": status,
            "checks": checks}


def abstract_status(status):
    """Map a concrete check status to the abstract pass/fail/unknown model."""
    return ABSTRACT_STATUS.get(status, "unknown")


def evaluate_policy(name, checks, base):
    """Run required checks and return a traceable, fail-closed policy result."""
    results = []
    for check in checks:
        arguments = check["arguments"]
        paths = {key: base / Path(value) for key, value in arguments.items()
                 if key not in ("expected_sha256", "trust_root")}
        kind = check["kind"]
        if kind == "sha256":
            evidence = [str(paths["artifact"])]
        elif kind == "manifest":
            evidence = [str(paths["manifest"]), str(paths["root"])]
        elif kind == "sbom":
            evidence = [str(paths["before"]), str(paths["after"])]
        else:
            evidence = [str(paths["evidence"])]
        try:
            if kind == "sha256":
                detail = verify(paths["artifact"], arguments["expected_sha256"])
            elif kind == "manifest":
                detail = verify_manifest(paths["manifest"], paths["root"])
            elif kind == "sbom":
                before_format, before_schema, before = parse_inventory(paths["before"])
                after_format, after_schema, after = parse_inventory(paths["after"])
                detail = {
                    "schema_version": SBOM_SCHEMA_VERSION, "status": "pass",
                    "before": {"format": before_format, "schema": before_schema,
                               "components": len(before)},
                    "after": {"format": after_format, "schema": after_schema,
                              "components": len(after)},
                    "diff": diff_inventories(before, after),
                }
            else:
                detail = verify_evidence(paths["evidence"], arguments["trust_root"])
        except (OSError, ValueError, RuntimeError) as exc:
            results.append({"id": check["id"], "kind": kind, "evidence_ref": evidence,
                            "status": "unknown", "error": str(exc)})
            continue
        results.append({"id": check["id"], "kind": kind, "evidence_ref": evidence,
                        "status": abstract_status(detail["status"]), "result": detail})
    if any(check["status"] == "unknown" for check in results):
        status = "unknown"
    elif any(check["status"] == "fail" for check in results):
        status = "fail"
    else:
        status = "pass"
    return {"schema_version": POLICY_SCHEMA_VERSION, "status": status,
            "policy": name, "checks": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, nargs="?")
    parser.add_argument("--sha256")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--sbom-before", type=Path)
    parser.add_argument("--sbom-after", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--trust-root")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--vuln-findings", type=Path)
    parser.add_argument("--max-db-age-hours", type=int)
    parser.add_argument("--blocking-severity")
    parser.add_argument("--now")
    args = parser.parse_args()
    if args.vuln_findings is not None or args.now is not None:
        if args.vuln_findings is None:
            parser.error("--vuln-findings is required with scan options")
        if args.max_db_age_hours is None or args.blocking_severity is None:
            parser.error("--max-db-age-hours and --blocking-severity are required")
        if (args.artifact is not None or args.sha256 is not None
                or args.manifest is not None or args.root is not None
                or args.sbom_before is not None or args.sbom_after is not None
                or args.evidence is not None or args.trust_root is not None
                or args.policy is not None or args.format != "json"):
            parser.error("vulnerability mode cannot be combined with other modes")
        try:
            now = (datetime.fromisoformat(args.now.replace("Z", "+00:00"))
                   if args.now is not None else datetime.now(timezone.utc))
            result = evaluate_scan(parse_scan(args.vuln_findings),
                                   args.max_db_age_hours, args.blocking_severity, now)
        except (ScanError, OSError, ValueError, RuntimeError) as exc:
            parser.exit(UNKNOWN_EXIT, f"error: {exc}\n")
        print(json.dumps(result, sort_keys=True))
        return exit_code(result)
    if args.policy is not None:
        if (args.artifact is not None or args.sha256 is not None
                or args.manifest is not None or args.root is not None
                or args.sbom_before is not None or args.sbom_after is not None
                or args.evidence is not None or args.trust_root is not None):
            parser.error("policy mode cannot be combined with other modes")
        try:
            name, checks = parse_policy(args.policy)
            result = evaluate_policy(name, checks, args.policy.resolve().parent)
        except (PolicyError, OSError, ValueError, RuntimeError) as exc:
            parser.exit(UNKNOWN_EXIT, f"error: {exc}\n")
        print(json.dumps(result, sort_keys=True) if args.format == "json"
              else render_markdown(result))
        return exit_code(result)
    if args.format != "json":
        parser.error("--format requires --policy")
    if args.evidence is not None or args.trust_root is not None:
        if args.evidence is None or args.trust_root is None:
            parser.error("--evidence and --trust-root must be used together")
        if (args.artifact is not None or args.sha256 is not None
                or args.manifest is not None or args.root is not None
                or args.sbom_before is not None or args.sbom_after is not None):
            parser.error("evidence mode cannot be combined with other modes")
        try:
            result = verify_evidence(args.evidence, args.trust_root)
        except (EvidenceError, OSError, RuntimeError) as exc:
            parser.exit(UNKNOWN_EXIT, f"error: {exc}\n")
    elif args.sbom_before is not None or args.sbom_after is not None:
        if args.sbom_before is None or args.sbom_after is None:
            parser.error("--sbom-before and --sbom-after must be used together")
        if (args.artifact is not None or args.sha256 is not None
                or args.manifest is not None or args.root is not None):
            parser.error("SBOM mode cannot be combined with other modes")
        try:
            before_format, before_schema, before = parse_inventory(args.sbom_before)
            after_format, after_schema, after = parse_inventory(args.sbom_after)
        except (UnsupportedSBOM, OSError, RuntimeError) as exc:
            parser.exit(UNKNOWN_EXIT, f"error: {exc}\n")
        result = {
            "schema_version": SBOM_SCHEMA_VERSION,
            "status": "pass",
            "before": {"format": before_format, "schema": before_schema,
                       "components": len(before)},
            "after": {"format": after_format, "schema": after_schema,
                      "components": len(after)},
            "diff": diff_inventories(before, after),
        }
    elif args.manifest is not None:
        if args.artifact is not None or args.sha256 is not None:
            parser.error("--manifest cannot be combined with an artifact or --sha256")
        if args.root is None:
            parser.error("--manifest requires --root")
        try:
            result = verify_manifest(args.manifest, args.root)
        except (ManifestError, OSError, RuntimeError) as exc:
            parser.exit(UNKNOWN_EXIT, f"error: {exc}\n")
    else:
        if args.artifact is None or args.sha256 is None:
            parser.error("an artifact and --sha256 are required without --manifest")
        if args.root is not None:
            parser.error("--root requires --manifest")
        try:
            result = verify(args.artifact, args.sha256)
        except OSError:
            parser.exit(UNKNOWN_EXIT, "error: unreadable artifact\n")
        except ValueError:
            parser.exit(UNKNOWN_EXIT, "error: invalid digest\n")
    print(json.dumps(result, sort_keys=True))
    return exit_code(result)


if __name__ == "__main__":
    raise SystemExit(main())

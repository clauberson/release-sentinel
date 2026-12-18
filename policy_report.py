"""Parse required-evidence policies and render deterministic CI reports."""
import json
import re
from pathlib import Path

POLICY_SCHEMA = 1
REQUIRED_KINDS = {
    "sha256": {"artifact", "expected_sha256"},
    "manifest": {"manifest", "root"},
    "sbom": {"before", "after"},
    "evidence": {"evidence", "trust_root"},
}
COMMON_FIELDS = {"id", "kind"}


class PolicyError(ValueError):
    """The policy is malformed, ambiguous or outside the supported contract."""


def parse_policy(path):
    """Return (name, checks) from a strict required-evidence policy."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"cannot read policy: {exc}") from exc
    if not isinstance(document, dict):
        raise PolicyError("policy root must be an object")
    if set(document) != {"policy_schema", "name", "required"}:
        raise PolicyError("policy must contain only policy_schema, name and required")
    if isinstance(document["policy_schema"], bool) or document["policy_schema"] != POLICY_SCHEMA:
        raise PolicyError("unsupported policy_schema")
    if not isinstance(document["name"], str) or not document["name"].strip():
        raise PolicyError("name must be a non-empty string")
    checks = document["required"]
    if not isinstance(checks, list) or not checks:
        raise PolicyError("required must be a non-empty array")
    seen = set()
    parsed = []
    for index, check in enumerate(checks, start=1):
        if not isinstance(check, dict):
            raise PolicyError(f"check {index} must be an object")
        kind = check.get("kind")
        if kind not in REQUIRED_KINDS:
            raise PolicyError(f"check {index}: unsupported kind: {kind}")
        expected = COMMON_FIELDS | REQUIRED_KINDS[kind]
        if set(check) != expected:
            raise PolicyError(f"check {index}: fields must be {sorted(expected)}")
        identifier = check["id"]
        if not isinstance(identifier, str) or not identifier.strip():
            raise PolicyError(f"check {index}: id must be a non-empty string")
        identifier = identifier.strip()
        if identifier in seen:
            raise PolicyError(f"duplicate check id: {identifier}")
        seen.add(identifier)
        for field in sorted(REQUIRED_KINDS[kind]):
            value = check[field]
            if not isinstance(value, str) or not value.strip():
                raise PolicyError(f"check {identifier}: {field} must be a non-empty string")
            if field == "expected_sha256" and not re.fullmatch(r"[0-9a-fA-F]{64}", value.strip()):
                raise PolicyError(f"check {identifier}: expected_sha256 must be 64 hex characters")
        parsed.append({"id": identifier, "kind": kind,
                       "arguments": {key: value.strip() for key, value in check.items()
                                     if key not in COMMON_FIELDS}})
    return document["name"].strip(), parsed


def render_markdown(result):
    """Render a report without writing files; CI owns redirection."""
    lines = ["# Release evidence report", "",
             f"Policy: {result['policy']}", f"Outcome: {result['status']}", "",
             "| Check | Kind | Evidence | Status |",
             "| --- | --- | --- | --- |"]
    for check in result["checks"]:
        evidence = "; ".join(check["evidence_ref"]).replace("|", "\\|")
        lines.append(f"| {check['id']} | {check['kind']} | {evidence} | {check['status']} |")
    lines.extend(["", "No release was created or modified.", ""])
    return "\n".join(lines)

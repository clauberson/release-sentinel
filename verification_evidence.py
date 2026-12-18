"""Consume recorded verification evidence from established tools (ADR-002)."""
import json
import re
from pathlib import Path

EVIDENCE_SCHEMA_VERSION = 4
SUPPORTED_TOOLS = {
    "cosign": {"2.4.0", "2.5.0"},
    "gh": {"2.60.0", "2.70.0"},
    "gpgv": {"2.4.0"},
    "slsa-verifier": {"2.7.0"},
}
REQUIRED = {"evidence_schema", "tool", "tool_version", "trust_root",
            "verification", "subject_sha256", "attestation_ref"}
OPTIONAL = {"generated_at"}
STATUSES = {"verified": "pass", "failed": "fail", "error": "unknown"}
KEY_MARKERS = ("-----BEGIN", "PRIVATE KEY")


class EvidenceError(ValueError):
    """Recorded evidence is malformed or outside the configured contract."""


def _string(document, field):
    value = document.get(field)
    if not isinstance(value, str) or not value.strip():
        raise EvidenceError(f"{field} must be a non-empty string")
    return value.strip()


def parse_evidence(path):
    """Validate a recorded evidence file without performing cryptography."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"cannot read evidence: {exc}") from exc
    if not isinstance(document, dict):
        raise EvidenceError("evidence root must be an object")
    keys = set(document)
    unexpected = keys - REQUIRED - OPTIONAL
    if unexpected:
        raise EvidenceError(f"unexpected evidence field: {sorted(unexpected)[0]}")
    if not REQUIRED <= keys:
        raise EvidenceError(f"missing evidence field: {sorted(REQUIRED - keys)[0]}")
    if isinstance(document["evidence_schema"], bool) or document["evidence_schema"] != 1:
        raise EvidenceError("unsupported evidence_schema")
    values = {field: _string(document, field) for field in
              ("tool", "tool_version", "trust_root", "verification",
               "subject_sha256", "attestation_ref")}
    if any(marker in value for value in values.values() for marker in KEY_MARKERS):
        raise EvidenceError("evidence must not contain key material")
    if values["tool"] not in SUPPORTED_TOOLS:
        raise EvidenceError(f"unsupported tool: {values['tool']}")
    if values["tool_version"] not in SUPPORTED_TOOLS[values["tool"]]:
        raise EvidenceError(f"unsupported {values['tool']} version: {values['tool_version']}")
    if values["verification"] not in STATUSES:
        raise EvidenceError(f"unsupported verification result: {values['verification']}")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", values["subject_sha256"]):
        raise EvidenceError("subject_sha256 must be 64 hexadecimal characters")
    if "generated_at" in document and not isinstance(document["generated_at"], str):
        raise EvidenceError("generated_at must be a string")
    return values


def verify_evidence(path, trust_root):
    """Map recorded evidence to the evidence status model under an explicit root."""
    evidence = parse_evidence(path)
    if not isinstance(trust_root, str) or not trust_root.strip():
        raise EvidenceError("trust_root must be a non-empty string")
    if evidence["trust_root"] != trust_root.strip():
        raise EvidenceError("trust root mismatch")
    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "status": STATUSES[evidence["verification"]],
        "tool": evidence["tool"],
        "tool_version": evidence["tool_version"],
        "trust_root": evidence["trust_root"],
        "subject_sha256": evidence["subject_sha256"].lower(),
        "attestation_ref": evidence["attestation_ref"],
    }

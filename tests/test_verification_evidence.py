"""Recorded verification evidence contract and failure paths (issue #5)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from verification_evidence import EvidenceError, parse_evidence, verify_evidence

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
TRUST_ROOT = "oidc:issuer=https://accounts.example.com;identity=release@example.com"
DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def run_cli(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "release_sentinel", *arguments],
        cwd=ROOT, capture_output=True, text=True, timeout=10, check=False,
    )


class VerificationEvidence(unittest.TestCase):
    """No keys collected, no crypto run: evidence is validated under an explicit root."""

    def run_evidence(self, name, trust_root=TRUST_ROOT):
        return run_cli("--evidence", str(FIXTURES / name), "--trust-root", trust_root)

    def test_valid_evidence_passes(self):
        result = self.run_evidence("evidence-valid.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), {
            "schema_version": 4, "status": "pass", "tool": "cosign",
            "tool_version": "2.4.0", "trust_root": TRUST_ROOT,
            "subject_sha256": DIGEST, "attestation_ref": "rekor:synthetic-0001",
        })

    def test_failed_verification_is_fail_not_unknown(self):
        result = self.run_evidence("evidence-failed.json")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout)["status"], "fail")

    def test_tool_error_is_unknown_not_fail(self):
        result = self.run_evidence("evidence-tool-error.json")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout)["status"], "unknown")

    def test_missing_evidence_file(self):
        result = run_cli("--evidence", str(FIXTURES / "absent.json"),
                         "--trust-root", TRUST_ROOT)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("error:", result.stderr)

    def test_unsupported_tool_version_rejected(self):
        result = self.run_evidence("evidence-unsupported-version.json")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("unsupported cosign version", result.stderr)

    def test_key_material_rejected(self):
        result = self.run_evidence("evidence-key-material.json",
                                   "keyring:/synthetic/trusted.gpg")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("key material", result.stderr)

    def test_unexpected_field_rejected(self):
        result = self.run_evidence("evidence-extra-field.json")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("private_key", result.stderr)

    def test_trust_root_mismatch_rejected(self):
        result = self.run_evidence("evidence-valid.json", "oidc:issuer=https://other.example")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("trust root mismatch", result.stderr)

    def test_malformed_evidence_rejected(self):
        base = {
            "evidence_schema": 1, "tool": "cosign", "tool_version": "2.4.0",
            "trust_root": TRUST_ROOT, "verification": "verified",
            "subject_sha256": DIGEST, "attestation_ref": "rekor:synthetic",
        }
        cases = {
            "invalid JSON": "{",
            "array root": "[]",
            "missing field": json.dumps({k: v for k, v in base.items()
                                         if k != "attestation_ref"}),
            "bad schema version": json.dumps({**base, "evidence_schema": 2}),
            "boolean schema version": json.dumps({**base, "evidence_schema": True}),
            "unknown tool": json.dumps({**base, "tool": "custom-crypto"}),
            "unknown verification": json.dumps({**base, "verification": "maybe"}),
            "bad digest": json.dumps({**base, "subject_sha256": "abc"}),
            "bad timestamp": json.dumps({**base, "generated_at": 123}),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            for name, body in cases.items():
                with self.subTest(case=name):
                    path.write_text(body, encoding="utf-8")
                    with self.assertRaises(EvidenceError):
                        parse_evidence(path)
                    result = run_cli("--evidence", str(path), "--trust-root", TRUST_ROOT)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_direct_contract_and_read_only(self):
        values = parse_evidence(FIXTURES / "evidence-valid.json")
        self.assertEqual(values["tool"], "cosign")
        self.assertEqual(verify_evidence(FIXTURES / "evidence-valid.json", TRUST_ROOT)["status"],
                         "pass")
        before = {path.name: path.read_bytes() for path in FIXTURES.glob("evidence-*.json")}
        self.assertEqual(self.run_evidence("evidence-valid.json").returncode, 0)
        self.assertEqual({path.name: path.read_bytes()
                          for path in FIXTURES.glob("evidence-*.json")}, before)

    def test_cli_mode_validation(self):
        evidence = str(FIXTURES / "evidence-valid.json")
        sbom = str(FIXTURES / "spdx-2.3-before.json")
        cases = (
            ("missing trust root", ["--evidence", evidence]),
            ("missing evidence", ["--trust-root", TRUST_ROOT]),
            ("mixed with sbom", ["--evidence", evidence, "--trust-root", TRUST_ROOT,
                                 "--sbom-before", sbom, "--sbom-after", sbom]),
        )
        for name, arguments in cases:
            with self.subTest(case=name):
                result = run_cli(*arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("error:", result.stderr)

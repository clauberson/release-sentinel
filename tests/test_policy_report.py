"""Required evidence policy, traceable report and fail-closed approval (issue #6)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from policy_report import PolicyError, parse_policy

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
DIGEST = "16a61584c1b323dd5fbfff614c2a12795a61e50820a49542ae0e0df8154c0c8b"


def run_cli(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "release_sentinel", *arguments],
        cwd=ROOT, capture_output=True, text=True, timeout=15, check=False,
    )


def write_policy(directory, checks, name="temporary"):
    path = Path(directory) / "policy.json"
    path.write_text(json.dumps({"policy_schema": 1, "name": name,
                                "required": checks}), encoding="utf-8")
    return path


class EvidencePolicy(unittest.TestCase):
    """A required check that fails or cannot be evaluated never approves a release."""

    def test_valid_policy_traces_every_check(self):
        result = run_cli("--policy", str(FIXTURES / "policy.json"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["schema_version"], 6)
        self.assertEqual(payload["status"], "pass")
        self.assertEqual(payload["policy"], "synthetic-release-gate")
        self.assertEqual([check["id"] for check in payload["checks"]],
                         ["checksum", "sbom", "signature"])
        self.assertTrue(all(check["status"] == "pass" for check in payload["checks"]))
        self.assertEqual([check["result"]["schema_version"] for check in payload["checks"]],
                         [1, 3, 4])
        self.assertTrue(all(Path(ref).is_file() for check in payload["checks"]
                            for ref in check["evidence_ref"]))

    def test_markdown_report(self):
        result = run_cli("--policy", str(FIXTURES / "policy.json"),
                         "--format", "markdown")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("# Release evidence report", result.stdout)
        self.assertIn("Policy: synthetic-release-gate", result.stdout)
        self.assertIn("Outcome: pass", result.stdout)
        self.assertIn("| Check | Kind | Evidence | Status |", result.stdout)
        self.assertIn("| signature | evidence |", result.stdout)
        self.assertIn("No release was created or modified.", result.stdout)

    def test_failed_required_check_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = write_policy(directory, [
                {"id": "checksum", "kind": "sha256",
                 "artifact": str(FIXTURES / "policy-artifact.txt"),
                 "expected_sha256": "0" * 64},
            ])
            result = run_cli("--policy", str(policy))
        self.assertEqual(result.returncode, 1, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "fail")
        self.assertEqual(payload["checks"][0]["status"], "fail")
        self.assertEqual(payload["checks"][0]["result"]["status"], "mismatch")

    def test_unknown_required_check_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = write_policy(directory, [
                {"id": "signature", "kind": "evidence",
                 "evidence": str(FIXTURES / "absent.json"),
                 "trust_root": "oidc:issuer=https://accounts.example.com"},
            ])
            result = run_cli("--policy", str(policy))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stderr, "")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "unknown")
        self.assertEqual(payload["checks"][0]["status"], "unknown")
        self.assertIn("error", payload["checks"][0])

    def test_unknown_takes_precedence_over_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = write_policy(directory, [
                {"id": "bad", "kind": "sha256",
                 "artifact": str(FIXTURES / "policy-artifact.txt"),
                 "expected_sha256": "0" * 64},
                {"id": "missing", "kind": "sha256",
                 "artifact": str(FIXTURES / "absent.txt"),
                 "expected_sha256": DIGEST},
            ])
            result = run_cli("--policy", str(policy), "--format", "markdown")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Outcome: unknown", result.stdout)
        self.assertIn("| bad | sha256 |", result.stdout)
        self.assertIn("| missing | sha256 |", result.stdout)
        self.assertIn("| fail |", result.stdout)  # failed check is still listed

    def test_malformed_policies_rejected(self):
        base_check = {"id": "checksum", "kind": "sha256",
                      "artifact": str(FIXTURES / "policy-artifact.txt"),
                      "expected_sha256": DIGEST}
        cases = {
            "invalid JSON": "{",
            "array root": "[]",
            "wrong schema": json.dumps({"policy_schema": 2, "name": "x", "required": [base_check]}),
            "boolean schema": json.dumps({"policy_schema": True, "name": "x", "required": [base_check]}),
            "empty required": json.dumps({"policy_schema": 1, "name": "x", "required": []}),
            "unknown kind": json.dumps({"policy_schema": 1, "name": "x", "required": [
                {"id": "x", "kind": "custom"}]}),
            "missing field": json.dumps({"policy_schema": 1, "name": "x", "required": [
                {"id": "x", "kind": "sha256", "artifact": "a"}]}),
            "extra field": json.dumps({"policy_schema": 1, "name": "x", "required": [
                {**base_check, "extra": "value"}]}),
            "duplicate id": json.dumps({"policy_schema": 1, "name": "x", "required": [
                base_check, base_check]}),
            "bad digest": json.dumps({"policy_schema": 1, "name": "x", "required": [
                {**base_check, "expected_sha256": "abc"}]}),
            "blank id": json.dumps({"policy_schema": 1, "name": "x", "required": [
                {**base_check, "id": "  "}]}),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            for name, body in cases.items():
                with self.subTest(case=name):
                    path.write_text(body, encoding="utf-8")
                    with self.assertRaises(PolicyError):
                        parse_policy(path)
                    result = run_cli("--policy", str(path))
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_deterministic_and_read_only(self):
        before = {path.name: path.read_bytes() for path in FIXTURES.iterdir() if path.is_file()}
        first = run_cli("--policy", str(FIXTURES / "policy.json"))
        second = run_cli("--policy", str(FIXTURES / "policy.json"))
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual({path.name: path.read_bytes()
                          for path in FIXTURES.iterdir() if path.is_file()}, before)

    def test_cli_mode_validation(self):
        policy = str(FIXTURES / "policy.json")
        cases = (
            ("format without policy", ["--format", "markdown"]),
            ("policy with artifact", ["--policy", policy, "artifact.txt"]),
            ("policy with sbom", ["--policy", policy, "--sbom-before", policy,
                                  "--sbom-after", policy]),
        )
        for name, arguments in cases:
            with self.subTest(case=name):
                result = run_cli(*arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("error:", result.stderr)

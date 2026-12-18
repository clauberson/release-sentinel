"""CLI evidence contract: versioned result and fail-closed exit codes (issue #1)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Independent reference vectors for the literal bytes b"abc" and b"abd".
VALID = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
OTHER = "a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9"


class EvidenceContract(unittest.TestCase):
    """Absent or invalid required evidence must not pass; errors are not mismatches."""

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-m", "release_sentinel", *arguments],
            cwd=ROOT, capture_output=True, text=True, timeout=10, check=False,
        )

    def test_missing_required_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact.bin"
            artifact.write_bytes(b"abc")
            result = self.run_cli(str(artifact))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("error:", result.stderr)

    def test_invalid_required_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact.bin"
            artifact.write_bytes(b"abc")
            for digest in ("", "not-hex", "a" * 63, "g" * 64, VALID + "00"):
                with self.subTest(digest=digest):
                    result = self.run_cli(str(artifact), "--sha256", digest)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("error: invalid digest", result.stderr)

    def test_unreadable_artifact_is_unknown_not_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "absent.bin"
            result = self.run_cli(str(artifact), "--sha256", VALID)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("error: unreadable artifact", result.stderr)
        self.assertNotIn("mismatch", result.stderr)

    def test_versioned_result_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact.bin"
            artifact.write_bytes(b"abc")
            for digest, code, status, actual in (
                (VALID, 0, "match", VALID),
                (OTHER, 1, "mismatch", VALID),
            ):
                with self.subTest(status=status):
                    result = self.run_cli(str(artifact), "--sha256", digest)
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(json.loads(result.stdout), {
                        "schema_version": 1, "status": status,
                        "expected_sha256": digest, "actual_sha256": actual,
                    })
            self.assertEqual(artifact.read_bytes(), b"abc")

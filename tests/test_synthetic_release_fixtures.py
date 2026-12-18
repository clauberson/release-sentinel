"""Offline CLI fixtures for release artifact verification (issue #3)."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Fixed SHA-256 reference vectors for the literal bytes b"abc" and b"abd".
EXPECTED = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
MODIFIED = "a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9"


class SyntheticReleaseFixtures(unittest.TestCase):
    """A digest match establishes byte equality, not authenticity or provenance."""

    def test_match_mismatch_and_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            valid = root / "valid.bin"
            changed = root / "modified.bin"
            missing = root / "missing.bin"
            valid.write_bytes(b"abc")
            changed.write_bytes(b"abd")
            for path, code, status, digest in (
                (valid, 0, "match", EXPECTED),
                (changed, 1, "mismatch", MODIFIED),
                (missing, 2, None, None),
            ):
                with self.subTest(path=path.name):
                    result = subprocess.run(
                        [sys.executable, "-m", "release_sentinel", str(path),
                         "--sha256", EXPECTED],
                        cwd=ROOT, capture_output=True, text=True, timeout=10,
                        check=False,
                    )
                    self.assertEqual(result.returncode, code, result.stderr)
                    if status is None:
                        self.assertEqual(result.stdout, "")
                        self.assertIn("error:", result.stderr)
                        self.assertFalse(path.exists())
                    else:
                        self.assertEqual(json.loads(result.stdout), {
                            "schema_version": 1, "status": status,
                            "expected_sha256": EXPECTED, "actual_sha256": digest,
                        })
                        self.assertEqual(result.stderr, "")
            self.assertEqual(valid.read_bytes(), b"abc")
            self.assertEqual(changed.read_bytes(), b"abd")

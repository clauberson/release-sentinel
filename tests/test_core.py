import hashlib
import tempfile
import unittest
from pathlib import Path
from release_sentinel import verify

class IntegrityTests(unittest.TestCase):
    def test_match_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "artifact"
            artifact.write_bytes(b"synthetic")
            expected = hashlib.sha256(b"synthetic").hexdigest()
            self.assertEqual(verify(artifact, expected.upper())["status"], "match")
            artifact.write_bytes(b"modified")
            self.assertEqual(verify(artifact, expected)["status"], "mismatch")

    def test_invalid_digest(self):
        with self.assertRaises(ValueError):
            verify("unused", "invalid")

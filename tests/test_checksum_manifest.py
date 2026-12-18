"""Safe SHA256SUMS subset: CLI and security boundary tests (issue #2)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Fixed reference vectors for the literal bytes b"abc" and b"abd".
ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
ABD = "a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9"


class ChecksumManifest(unittest.TestCase):
    """The manifest is untrusted input: paths stay inside an explicit root."""

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-m", "release_sentinel", *arguments],
            cwd=ROOT, capture_output=True, text=True, timeout=10, check=False,
        )

    def run_manifest(self, root, lines):
        manifest = root.parent / "SHA256SUMS"
        manifest.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        return self.run_cli("--manifest", str(manifest), "--root", str(root)), manifest

    def test_valid_manifest_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            (root / "a.bin").write_bytes(b"abc")
            (root / "b.bin").write_bytes(b"abd")
            result, manifest = self.run_manifest(root, [
                f"{ABC}  a.bin", "# generated fixture", "", f"{ABD.upper()}  b.bin",
            ])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            payload = json.loads(result.stdout)
            self.assertEqual(payload["schema_version"], 2)
            self.assertEqual(payload["status"], "pass")
            self.assertEqual([check["artifact"] for check in payload["checks"]],
                             ["a.bin", "b.bin"])
            self.assertTrue(all(check["status"] == "pass" for check in payload["checks"]))
            self.assertEqual(payload["checks"][0]["expected_sha256"], ABC)
            self.assertEqual(payload["checks"][0]["actual_sha256"], ABC)
            self.assertEqual(payload["checks"][1]["expected_sha256"], ABD)
            self.assertEqual((root / "a.bin").read_bytes(), b"abc")
            self.assertEqual((root / "b.bin").read_bytes(), b"abd")
            self.assertTrue(manifest.exists())

    def test_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            (root / "a.bin").write_bytes(b"abd")
            result, _ = self.run_manifest(root, [f"{ABC}  a.bin"])
        self.assertEqual(result.returncode, 1, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "fail")
        self.assertEqual(payload["checks"][0]["status"], "fail")
        self.assertEqual(payload["checks"][0]["actual_sha256"], ABD)

    def test_missing_artifact_is_unknown_not_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            result, _ = self.run_manifest(root, [f"{ABC}  absent.bin"])
        self.assertEqual(result.returncode, 2, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "unknown")
        self.assertEqual(payload["checks"][0]["status"], "unknown")
        self.assertEqual(payload["checks"][0]["error"], "unreadable artifact")

    def test_malformed_manifests_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            (root / "a.bin").write_bytes(b"abc")
            cases = {
                "wrong digest length": f"{ABC[:-1]}  a.bin",
                "single space": f"{ABC} a.bin",
                "wildcard separator": f"{ABC} *a.bin",
                "absolute path": f"{ABC}  /etc/passwd",
                "traversal": f"{ABC}  ../outside.bin",
                "dot segment": f"{ABC}  ./a.bin/../a.bin",
                "backslash": f"{ABC}  sub\\a.bin",
                "empty segment": f"{ABC}  sub//a.bin",
                "trailing space": f"{ABC}  a.bin ",
                "duplicate": f"{ABC}  a.bin\n{ABC}  a.bin",
                "duplicate after normalization": f"{ABC}  a.bin\n{ABC}  ./a.bin",
                "empty manifest": "# nothing here",
            }
            for name, body in cases.items():
                with self.subTest(case=name):
                    manifest = root.parent / "SHA256SUMS"
                    manifest.write_text(body + "\n", encoding="utf-8")
                    result = self.run_cli("--manifest", str(manifest), "--root", str(root))
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("error:", result.stderr)

    def test_symlink_in_path_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            (root / "a.bin").write_bytes(b"abc")
            (root / "link.bin").symlink_to(root / "a.bin")
            result, _ = self.run_manifest(root, [f"{ABC}  link.bin"])
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("symlink", result.stderr)

    def test_symlinked_directory_component_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            outside = Path(directory) / "outside"
            outside.mkdir()
            (outside / "a.bin").write_bytes(b"abc")
            (root / "escape").symlink_to(outside, target_is_directory=True)
            result, _ = self.run_manifest(root, [f"{ABC}  escape/a.bin"])
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("symlink", result.stderr)

    def test_inputs_are_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            (root / "a.bin").write_bytes(b"abc")
            before = {path.name: path.read_bytes() for path in root.iterdir()}
            result, _ = self.run_manifest(root, [f"{ABC}  a.bin"])
            after = {path.name: path.read_bytes() for path in root.iterdir()}
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(after, before)

    def test_cli_mode_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            root.mkdir()
            (root / "a.bin").write_bytes(b"abc")
            manifest = root.parent / "SHA256SUMS"
            manifest.write_text(f"{ABC}  a.bin\n", encoding="utf-8")
            cases = (
                ("--manifest without root", ["--manifest", str(manifest)]),
                ("--root without manifest", ["--root", str(root)]),
                ("mixed modes", ["--manifest", str(manifest), "--root", str(root),
                                 str(root / "a.bin")]),
            )
            for name, arguments in cases:
                with self.subTest(case=name):
                    result = self.run_cli(*arguments)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("error:", result.stderr)

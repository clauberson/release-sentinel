"""SBOM normalization and deterministic inventory diff (issue #4)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sbom_inventory import UnsupportedSBOM, diff_inventories, parse_inventory

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
GOLDEN = json.loads((FIXTURES / "expected-diff.json").read_text(encoding="utf-8"))


def run_cli(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "release_sentinel", *arguments],
        cwd=ROOT, capture_output=True, text=True, timeout=10, check=False,
    )


class SBOMInventory(unittest.TestCase):
    """Supported schemas normalize to one identity model; unsupported input fails closed."""

    def check_golden(self, before_name, after_name, before_format, before_schema,
                     after_format, after_schema):
        result = run_cli("--sbom-before", str(FIXTURES / before_name),
                         "--sbom-after", str(FIXTURES / after_name))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["schema_version"], 3)
        self.assertEqual(payload["status"], "pass")
        self.assertEqual(payload["before"], {"format": before_format,
                                             "schema": before_schema, "components": 2})
        self.assertEqual(payload["after"], {"format": after_format,
                                            "schema": after_schema, "components": 2})
        self.assertEqual(payload["diff"], GOLDEN)
        return result.stdout

    def test_spdx_golden_diff(self):
        self.check_golden("spdx-2.3-before.json", "spdx-2.3-after.json",
                          "spdx", "SPDX-2.3", "spdx", "SPDX-2.3")

    def test_cyclonedx_golden_diff(self):
        self.check_golden("cyclonedx-1.5-before.json", "cyclonedx-1.5-after.json",
                          "cyclonedx", "1.5", "cyclonedx", "1.5")

    def test_cross_format_diff(self):
        self.check_golden("spdx-2.3-before.json", "cyclonedx-1.5-after.json",
                          "spdx", "SPDX-2.3", "cyclonedx", "1.5")

    def test_deterministic_output(self):
        first = self.check_golden("spdx-2.3-before.json", "spdx-2.3-after.json",
                                  "spdx", "SPDX-2.3", "spdx", "SPDX-2.3")
        second = run_cli("--sbom-before", str(FIXTURES / "spdx-2.3-before.json"),
                         "--sbom-after", str(FIXTURES / "spdx-2.3-after.json")).stdout
        self.assertEqual(first, second)

    def test_parse_inventory_normalizes_purl_and_version(self):
        fmt, schema, components = parse_inventory(FIXTURES / "spdx-2.3-before.json")
        self.assertEqual((fmt, schema), ("spdx", "SPDX-2.3"))
        self.assertEqual(components, {"pkg:generic/alpha-lib": "1.0.0", "beta-lib": "2.0.0"})

    def test_diff_inventories_is_sorted(self):
        diff = diff_inventories({"z": "1", "a": "1"}, {"y": "2", "a": "2"})
        self.assertEqual([item["id"] for item in diff["added"]], ["y"])
        self.assertEqual([item["id"] for item in diff["removed"]], ["z"])
        self.assertEqual([item["id"] for item in diff["changed"]], ["a"])

    def test_unsupported_schema_reported_as_unknown(self):
        unsupported = str(FIXTURES / "spdx-3.0-unsupported.json")
        supported = str(FIXTURES / "spdx-2.3-before.json")
        for before, after in ((unsupported, supported), (supported, unsupported)):
            with self.subTest(before=before, after=after):
                result = run_cli("--sbom-before", before, "--sbom-after", after)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("unsupported SPDX version", result.stderr)

    def test_malformed_documents_rejected(self):
        documents = {
            "invalid JSON": "{",
            "array root": "[]",
            "missing packages": '{"spdxVersion": "SPDX-2.3"}',
            "missing component name": '{"specVersion": "1.5", "components": [{"version": "1"}]}',
            "wrong field type": '{"specVersion": "1.5", "components": [{"name": "x", "version": 1}]}',
            "unrecognized format": '{"name": "nothing useful"}',
            "duplicate versions": '{"specVersion": "1.5", "components": ['
                '{"name": "a", "purl": "pkg:generic/a@1.0.0"},'
                '{"name": "a", "purl": "pkg:generic/a@2.0.0"}]}',
            "case-insensitive duplicate": '{"specVersion": "1.5", "components": ['
                '{"name": "Alpha", "version": "1"}, {"name": "alpha", "version": "2"}]}',
        }
        supported = str(FIXTURES / "spdx-2.3-before.json")
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "bad.json"
            for name, body in documents.items():
                with self.subTest(case=name):
                    bad.write_text(body, encoding="utf-8")
                    result = run_cli("--sbom-before", str(bad), "--sbom-after", supported)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("error:", result.stderr)

    def test_ambiguous_identity_raises_directly(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "bad.json"
            bad.write_text('{"specVersion": "1.5", "components": ['
                           '{"name": "a", "version": "1"},'
                           '{"name": "a", "version": "2"}]}', encoding="utf-8")
            with self.assertRaises(UnsupportedSBOM):
                parse_inventory(bad)

    def test_inputs_are_read_only(self):
        paths = [FIXTURES / "spdx-2.3-before.json", FIXTURES / "spdx-2.3-after.json"]
        before = [path.read_bytes() for path in paths]
        result = run_cli("--sbom-before", str(paths[0]), "--sbom-after", str(paths[1]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_cli_mode_validation(self):
        supported = str(FIXTURES / "spdx-2.3-before.json")
        cases = (
            ("missing after", ["--sbom-before", supported]),
            ("missing before", ["--sbom-after", supported]),
            ("mixed with manifest", ["--sbom-before", supported,
                                     "--sbom-after", supported, "--manifest", supported]),
        )
        for name, arguments in cases:
            with self.subTest(case=name):
                result = run_cli(*arguments)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("error:", result.stderr)

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/compile-ai-policy-catalog.mjs"
POLICY = "AGCF-AGT-001"


class PolicyCatalogTest(unittest.TestCase):
    """The build check that decides what may ship: run on a copy holding one policy."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.packages = self.root / "policy-packages/agcf"
        shutil.copytree(ROOT / "policy-packages/agcf" / POLICY, self.packages / POLICY)
        (self.root / "backend/src/main/resources/ai-grid").mkdir(parents=True)
        index = json.loads((ROOT / "policy-packages/agcf/catalog.json").read_text())
        self.entries = [entry for entry in index["policies"] if entry["policyId"] == POLICY]
        self.save()
        self.assertEqual(0, self.compile("--write").returncode)

    def save(self):
        (self.packages / "catalog.json").write_text(json.dumps({"policies": self.entries}))

    def compile(self, *args):
        env = {**os.environ, "AI_POLICY_ROOT": str(self.root)}
        env.pop("POLICY_BASE_SHA", None)
        return subprocess.run(["node", str(SCRIPT), *args], env=env, capture_output=True, text=True)

    def refused(self, message, *args):
        result = self.compile(*args)
        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn(message, result.stderr)

    def test_current_bundle_passes_and_a_stale_one_does_not(self):
        self.assertEqual(0, self.compile().returncode)
        self.entries[0]["status"] = "retired"
        self.save()
        self.refused("is stale")

    def test_an_edited_package_is_refused(self):
        file = self.packages / POLICY / "1.0.0.json"
        file.write_text(file.read_text().replace('"name"', '"name" ', 1))
        self.refused("add a new version instead of editing one", "--write")

    def test_an_unlisted_version_is_refused(self):
        shutil.copy(self.packages / POLICY / "1.0.0.json", self.packages / POLICY / "9.0.0.json")
        self.refused("9.0.0: not listed")

    def test_release_needs_a_failing_a_passing_and_an_undecided_case(self):
        cases = self.packages / POLICY / "1.0.0.cases.json"
        cases.unlink(missing_ok=True)
        self.entries[0]["status"] = "released"
        self.save()
        self.refused("released without test cases", "--write")
        cases.write_text(json.dumps({"cases": [{"expect": "FAIL"}, {"expect": "PASS"}]}))
        self.refused("released without a NO_DECISION test case", "--write")
        cases.write_text(json.dumps({"cases": [{"expect": value} for value in ("FAIL", "PASS", "NO_DECISION")]}))
        self.assertEqual(0, self.compile("--write").returncode)
        bundle = json.loads((self.root / "backend/src/main/resources/ai-grid/policy-catalog.json").read_text())
        self.assertEqual("RELEASED", bundle["policies"][0]["status"])


if __name__ == "__main__":
    unittest.main()

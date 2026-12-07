"""Exercise the nightly Commit verdict using the shell body run by Actions."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/dogfood-commit.yml"


class DogfoodCommitTests(unittest.TestCase):
    def setUp(self):
        doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        self.steps = doc["jobs"]["commit"]["steps"]

    def test_artifact_upload_precedes_verdict(self):
        names = [step["name"] for step in self.steps]
        publish = names.index("Upload evidence")
        gate = names.index("Publish job summary and gate on evidence")
        self.assertLess(publish, gate)
        for index in (publish, gate):
            self.assertIn("steps.audit.outcome == 'failure'", self.steps[index]["if"])

    @unittest.skipUnless(shutil.which("jq"), "verdict step needs jq")
    def test_only_one_boolean_pass_is_green(self):
        body = next(step["run"] for step in self.steps
                    if step["name"] == "Publish job summary and gate on evidence")
        cases = {
            '{"passed": true}': 0,
            '{"passed": false, "errors": ["scanner did not run"]}': 1,
            '{"passed": "true"}': 1,
            '{"passed": true}\n{"passed": true}': 1,
            "{}": 1,
            "{": 1,
            None: 1,
        }
        for evidence, status in cases.items():
            with self.subTest(evidence=evidence), tempfile.TemporaryDirectory() as tmp:
                audit = pathlib.Path(tmp) / "commit-dogfood"
                audit.mkdir()
                if evidence is not None:
                    (audit / "combined-evidence.json").write_text(evidence, encoding="utf-8")
                (audit / "comment.md").write_text("# Commit report\n", encoding="utf-8")
                summary = audit.parent / "summary.md"
                env = dict(os.environ, RUNNER_TEMP=tmp, GITHUB_STEP_SUMMARY=str(summary))
                result = subprocess.run(["bash", "-c", body], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertEqual(summary.read_text(encoding="utf-8"), "# Commit report\n")

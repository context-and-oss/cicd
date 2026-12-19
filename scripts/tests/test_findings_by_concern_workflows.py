"""The findings-by-concern artifact: uploaded on its own, named in the report
only after an upload that produced it, and reachable from every workflow that
renders a report.

Asserted on the checked-in workflow text, without a YAML dependency, like the
other workflow tests here. The footer's shell is also run, so the line a reader
sees is checked as rendered rather than as written.
"""
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

# workflow -> (artifact name as written, report path, job id or None)
REPORTING = {
    ".github/workflows/precommit.yml": ("precommit-concerns", "${{ steps.execute.outputs.evidence-path }}/comment.md", "precommit"),
    ".github/workflows/commit.yml": ("commit-concerns", "${{ steps.execute.outputs.evidence-path }}/comment.md", "commit"),
    ".github/workflows/dast.yml": ("dast-concerns-${{ inputs.mode }}", "./dast-evidence/comment.md", "dast"),
    ".github/workflows/dogfood-precommit.yml": ("precommit-dogfood-concerns", "${{ steps.execute.outputs.evidence-path }}/comment.md", None),
}


def steps_of(text):
    return re.split(r"(?m)^      - ", text.split("    steps:\n", 1)[1])[1:]


def named(steps, name):
    found = [i for i, s in enumerate(steps) if s.startswith(f"name: {name}\n")]
    if len(found) != 1:
        raise AssertionError(f"expected one step named {name!r}, found {len(found)}")
    return found[0]


class FindingsByConcernWorkflows(unittest.TestCase):
    def test_each_reporting_workflow_uploads_then_names_then_reports(self):
        for rel, (artifact, report, _) in REPORTING.items():
            with self.subTest(workflow=rel):
                steps = steps_of((ROOT / rel).read_text())
                stage = named(steps, "Stage findings by concern")
                upload = named(steps, "Upload findings by concern")
                footer = named(steps, "Name the findings artifact in the report")
                summary = named(steps, "Publish job summary")
                # The pointer is written after the upload and before anything
                # publishes the report, so no report names an artifact that
                # was not uploaded first.
                self.assertLess(stage, upload)
                self.assertLess(upload, footer)
                self.assertLess(footer, summary)
                comments = [i for i, s in enumerate(steps) if s.startswith("name: Post PR comment\n")]
                for c in comments:
                    self.assertLess(footer, c)

                up = steps[upload]
                self.assertIn("id: upload-concerns\n", up)
                self.assertIn(f"name: {artifact}\n", up)
                self.assertIn("path: ${{ runner.temp }}/cicd-concerns/\n", up)
                self.assertIn("overwrite: true\n", up)
                ready = "always()"
                if "steps.execute" in report:
                    ready += " && steps.execute.outcome == 'success' && steps.execute.outputs.evidence-path != ''"
                    self.assertIn("EVIDENCE_DIR: ${{ steps.execute.outputs.evidence-path }}", steps[stage])
                else:
                    ready += " && steps.scan.outcome == 'success'"
                self.assertIn(f"if: {ready}\n", up)

                f = steps[footer]
                self.assertIn("if: always() && steps.upload-concerns.outputs.artifact-id != ''\n", f)
                self.assertIn(f"CONCERNS_ARTIFACT: {artifact}\n", f)
                self.assertIn(f"REPORT: {report}\n", f)
                # Values reach the shell as environment, never as source.
                body = f.split("        run: |\n", 1)[1]
                self.assertNotIn("${{", body)

    def test_the_output_is_empty_unless_something_was_uploaded(self):
        for rel, (artifact, _, job) in REPORTING.items():
            if job is None:
                continue
            with self.subTest(workflow=rel):
                text = (ROOT / rel).read_text()
                self.assertIn(f"value: ${{{{ jobs.{job}.outputs.concerns-artifact }}}}", text)
                self.assertRegex(
                    text,
                    r"concerns-artifact: \$\{\{ steps\.upload-concerns\.outputs\.artifact-id != '' && .+ \|\| '' \}\}",
                )

    def test_staging_keeps_the_paths_the_index_names(self):
        # index.json names its files as concerns/<concern>.json. Uploading the
        # concerns directory itself would put them at the artifact root.
        for rel in list(REPORTING) + [".github/workflows/commit-monorepo.yml"]:
            with self.subTest(workflow=rel):
                steps = steps_of((ROOT / rel).read_text())
                stage = steps[named(steps, "Stage findings by concern")]
                script = stage.split("        run: |\n", 1)[1]
                script = "\n".join(line[10:] for line in script.splitlines())
                with tempfile.TemporaryDirectory() as tmp:
                    evidence = pathlib.Path(tmp, "evidence")
                    (evidence / "concerns").mkdir(parents=True)
                    (evidence / "concerns" / "index.json").write_text("{}")
                    (evidence / "concerns" / "sast.json").write_text("{}")
                    runner_temp = pathlib.Path(tmp, "runner")
                    runner_temp.mkdir()
                    env = dict(os.environ, EVIDENCE_DIR=str(evidence), RUNNER_TEMP=str(runner_temp))
                    subprocess.run(["bash", "-c", script], check=True, env=env)
                    staged = sorted(str(p.relative_to(runner_temp / "cicd-concerns")) for p in (runner_temp / "cicd-concerns").rglob("*.json"))
                    self.assertEqual(staged, ["concerns/index.json", "concerns/sast.json"])

                    # A run that wrote no concerns stages nothing, so the
                    # upload finds no files and the report names nothing.
                    for p in (evidence / "concerns").iterdir():
                        p.unlink()
                    (evidence / "concerns").rmdir()
                    subprocess.run(["bash", "-c", script], check=True, env=env)
                    self.assertEqual(list((runner_temp / "cicd-concerns").iterdir()), [])

    def test_the_footer_names_the_artifact_and_the_command(self):
        steps = steps_of((ROOT / ".github/workflows/precommit.yml").read_text())
        footer = steps[named(steps, "Name the findings artifact in the report")]
        script = "\n".join(line[10:] for line in footer.split("        run: |\n", 1)[1].splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            report = pathlib.Path(tmp, "comment.md")
            report.write_text("<!-- cicd-pipeline:precommit -->\n## precommit\n\n[→ View run](https://example.test/runs/42)\n")
            env = dict(os.environ, CONCERNS_ARTIFACT="precommit-concerns", REPORT=str(report),
                       GITHUB_RUN_ID="42", GITHUB_REPOSITORY="example-org/example-repo")
            subprocess.run(["bash", "-c", script], check=True, env=env)
            text = report.read_text()
            self.assertTrue(text.startswith("<!-- cicd-pipeline:precommit -->\n"), "the update marker must stay on line 1")
            self.assertTrue(text.endswith(
                "\n**Findings by concern:** artifact `precommit-concerns` in this run: `concerns/index.json` "
                "and one JSON file per concern. `gh run download 42 -R example-org/example-repo -n precommit-concerns`\n"
            ), text)

            # No report, no footer and no failure: the composite may have
            # failed before writing one, and the gate step says so.
            missing = pathlib.Path(tmp, "absent.md")
            subprocess.run(["bash", "-c", script], check=True, env=dict(env, REPORT=str(missing)))
            self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()

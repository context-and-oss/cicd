"""Run the shipping gate scripts against the same good and bad evidence."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
FAILED_CHECK = '{"passed":false,"errors":["tool did not run"]}'
CASES = {
    '{"passed":true}': True,
    FAILED_CHECK: False,
    '{"passed":"true"}': False,
    '{"passed":null}': False,
    '{}': False,
    '': False,
    'bad json': False,
    '{"passed":false}\n{"passed":true}': False,
}


def load(path):
    return yaml.load((ROOT / path).read_text(), Loader=yaml.BaseLoader)


class EvidenceGates(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.audit = self.root / "audit-evidence"
        self.audit.mkdir()
        self.verdict = self.audit / "combined-evidence.json"
        self.output = self.root / "output"

    def run_script(self, body, **env):
        self.output.write_text("")
        return subprocess.run(
            ["bash", "-ec", body], cwd=self.root, capture_output=True, text=True,
            env={**os.environ, "GITHUB_OUTPUT": str(self.output), **env},
        )

    def test_summary_explains_missing_report_without_changing_gate(self):
        for lane in ("commit", "precommit", "dogfood-precommit"):
            jobs = load(f".github/workflows/{lane}.yml")["jobs"]
            steps = [step for job in jobs.values() for step in job.get("steps", [])]
            summary = next(s for s in steps if s.get("name") == "Publish job summary")
            self.assertEqual(summary["if"], "always()")
            self.assertEqual(summary["env"]["EVIDENCE_PATH"], "${{ steps.execute.outputs.evidence-path }}")
            target = self.root / "summary"
            report = self.audit / "comment.md"
            report.unlink(missing_ok=True)
            content = "**Existing report**\n\n| data | 1 |"
            for outcome, path, body in [("success", str(self.audit), None),
                                        ("success", str(self.audit), ""),
                                        ("success", str(self.audit), content),
                                        ("failure", str(self.audit), content),
                                        ("failure", "", content)]:
                with self.subTest(lane=lane, outcome=outcome, path=path, body=body):
                    target.write_text("Earlier step\n")
                    if body is not None:
                        report.write_text(body)
                    result = self.run_script(summary["run"], EXECUTION=outcome, EVIDENCE_PATH=path,
                                             GITHUB_STEP_SUMMARY=str(target))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if outcome == "success" and body:
                        self.assertEqual(target.read_text(), "Earlier step\n" + body)
                    else:
                        self.assertIn("evidence report was generated", target.read_text())
                        self.assertNotIn(content, target.read_text())
            if lane == "commit":
                gate = next(s for s in steps if s.get("id") == "gate")
                result = self.run_script(gate["run"], EXECUTION="success", EVIDENCE_PATH=str(self.audit))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("combined-evidence.json", result.stderr)
                self.assertEqual(self.passed_output(), "false")

    def test_github(self):
        (self.root / "dast-evidence").symlink_to(self.audit, target_is_directory=True)
        for lane in ("precommit", "commit", "commit-monorepo", "dast"):
            job = load(f".github/workflows/{lane}.yml")["jobs"][lane.split("-")[0]]
            gate = next(step for step in job["steps"] if step.get("id") == "gate")
            for raw, want in CASES.items():
                with self.subTest(lane=lane, raw=raw):
                    self.verdict.write_text(raw)
                    run = self.run_script(gate["run"], EXECUTION="success", UPLOAD="success",
                                          EVIDENCE_PATH=str(self.audit))
                    self.assertEqual(run.returncode == 0, want, run.stderr)
                    self.assertEqual(self.passed_output(), str(want).lower())
            with self.subTest(lane=lane, execution="failed"):
                self.verdict.write_text('{"passed":true}')
                run = self.run_script(gate["run"], EXECUTION="failure", UPLOAD="success",
                                      EVIDENCE_PATH=str(self.audit))
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(self.passed_output(), "false")

    def passed_output(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())["passed"]

    def test_azure(self):
        templates = list((ROOT / "templates/azure-devops").rglob("*commit.yml"))
        self.assertEqual(len(templates), 4)
        for path in templates:
            steps = load(path)["steps"]
            gate = next(s["bash"] for s in steps if s.get("displayName") == "Gate on the evidence verdict")
            for raw, want in CASES.items():
                with self.subTest(template=path, raw=raw):
                    self.verdict.write_text(raw)
                    run = self.run_script(gate, CICDEVIDENCEDIR=str(self.audit))
                    self.assertEqual(run.returncode == 0, want, run.stderr)

    def test_azure_keeps_only_passing_candidates_outside_the_audit(self):
        for path in (ROOT / "templates/azure-devops").rglob("commit.yml"):
            steps = {s.get("displayName"): s for s in load(path)["steps"]}
            select = steps["Select passing deployable candidate"]["bash"]
            publish = steps["Upload deployable candidate"]
            self.assertEqual(publish["publish"], "$(CicdBuildDir)")
            self.assertIn("succeeded()", publish["condition"])
            for raw, want in CASES.items():
                with self.subTest(template=path, raw=raw):
                    with tempfile.TemporaryDirectory(dir=self.root) as tmp:
                        audit = Path(tmp) / "audit-evidence"
                        payload = audit / "artifacts"
                        payload.mkdir(parents=True)
                        (payload / "build").write_bytes(b"candidate")
                        verdict = audit / self.verdict.name
                        verdict.write_text(raw)
                        run = self.run_script(select, CICDEVIDENCEDIR=str(audit))
                        self.assertEqual(run.returncode, 0, run.stderr)
                        self.assertEqual(verdict.read_text(), raw)
                        self.assertFalse(payload.exists())
                        build = Path(tmp) / "commit-build"
                        self.assertEqual(build.exists(), want)
                        if want:
                            self.assertIn(f"variable=CicdBuildDir]{build}", run.stdout)
                            self.assertEqual((build / "build").read_bytes(), b"candidate")
                        else:
                            self.assertNotIn("variable=CicdBuildDir]", run.stdout)

    def test_export_handoff(self):
        """A failed call can leave a valid-looking file. Never publish its path."""
        self.install_stubs()
        scratch = self.root / "agent tmp"
        scratch.mkdir()
        self.verdict.write_text('{"passed":true}')
        env = dict(PATH=f"{self.root}:{os.environ['PATH']}", PRODUCE="1", RAW=FAILED_CHECK,
                   RUNNER_TEMP=str(scratch), AGENT_TEMPDIRECTORY=str(scratch))
        for lane in ("commit", "precommit", "dogfood-precommit", "commit-monorepo"):
            job = next(j for j in load(f".github/workflows/{lane}.yml")["jobs"].values()
                       if any(step.get("id") == "execute" for step in j.get("steps", [])))
            steps = {step.get("id"): step for step in job["steps"]}
            execute = steps["execute"]["run"]
            self.assertIn("steps.execute.outputs.evidence-path", steps["upload"]["with"]["path"])
            self.assertIn("steps.execute.outcome == 'success'", steps["upload"]["if"])
            if lane in ("precommit", "commit"):
                self.assertIn("steps.upload.outputs.artifact-id", job["outputs"]["evidence-artifact"])
            # Exercise the actual export tail. Replace the disk monitor with a
            # pass-through, keeping Dagger's exit status and the final argument.
            body = 'run_with_disk_guard() { "$@"; }\nextra=()\n'
            body += execute[execute.index("evidence_dir=$(mktemp"):]
            if lane == "commit-monorepo":
                env["SOURCE_PATHS"] = "app"
            for code in ("0", "1"):
                with self.subTest(lane=lane, export_exit=code):
                    run = self.run_script(body, **env, EXIT_CODE=code)
                    self.check_handoff(run, code, self.output.read_text(), "evidence-path=", scratch)
        for path in (ROOT / "templates/azure-devops").rglob("*commit.yml"):
            steps = {s.get("displayName"): s for s in load(path)["steps"]}
            execute = steps[f"Run {path.stem} composite"]["bash"]
            # Model the agent expanding its built-in macros before Bash.
            body = 'extra=()\n' + execute[execute.index("run_dir="):]
            body = re.sub(r"\$\([A-Za-z.]+\)", "example", body)
            self.assertEqual(steps["Upload evidence"]["publish"], "$(CicdEvidenceDir)")
            for code in ("0", "1"):
                with self.subTest(template=path, export_exit=code):
                    run = self.run_script("set +e\n" + body, **env, EXIT_CODE=code)
                    self.check_handoff(run, code, run.stdout, "variable=CicdEvidenceDir]", scratch)
        self.assertEqual(self.verdict.read_text(), '{"passed":true}')

    def check_handoff(self, run, code, output, marker, scratch):
        if code == "1":
            self.assertNotEqual(run.returncode, 0)
            self.assertNotIn(marker, output)
        else:
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn(marker, output)
            bundle = Path(output.split(marker, 1)[1].strip())
            self.assertIn(scratch, bundle.parents)
            self.assertEqual((bundle / self.verdict.name).read_text(), FAILED_CHECK)

    def install_stubs(self):
        for name, body in {
            "docker": "exit 0",
            "dagger": """
                [ -n "$PRODUCE" ] || exit 0
                mkdir -p "${!#}"
                printf '%s' "$RAW" > "${!#}/combined-evidence.json"
                exit "${EXIT_CODE:-0}"
            """,
        }.items():
            exe = self.root / name
            exe.write_text("#!/usr/bin/env bash\n" + body)
            exe.chmod(0o755)

    def test_local(self):
        self.install_stubs()
        env = dict(PATH=f"{self.root}:{os.environ['PATH']}", CICD_DIFF_BASE="none",
                   CICD_OUT=str(self.audit), SKIP_CICD_PREPUSH="0")
        for entry in ("scripts/cicd-prepush", "templates/local/scripts/cicd-prepush"):
            for mode in ("blocking", "advisory"):
                for raw, want in CASES.items():
                    with self.subTest(entry=entry, raw=raw, mode=mode):
                        run = self.run_script('"$ENTRY"', **env, ENTRY=str(ROOT / entry),
                                              CICD_PREPUSH_MODE=mode, RAW=raw, PRODUCE="1")
                        allowed = want or (mode == "advisory" and raw == FAILED_CHECK)
                        self.assertEqual(run.returncode == 0, allowed, run.stderr)
                with self.subTest(entry=entry, stale=True, mode=mode):
                    self.verdict.write_text('{"passed":true}')
                    keep = self.audit / "unrelated"
                    keep.write_text("untouched")
                    run = self.run_script('"$ENTRY"', **env, ENTRY=str(ROOT / entry),
                                          CICD_PREPUSH_MODE=mode, PRODUCE="")
                    self.assertNotEqual(run.returncode, 0)
                    self.assertEqual(keep.read_text(), "untouched")

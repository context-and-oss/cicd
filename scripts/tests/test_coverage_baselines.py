"""Execute the actual platform lookup scripts with deterministic API responses."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]


def load(path):
    return yaml.load((ROOT / path).read_text(), Loader=yaml.BaseLoader)


class BaselineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="baseline test ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "output"

    def stub(self, name, body):
        path = self.root / name
        path.write_text("#!/usr/bin/env bash\nset -eu\n" + body)
        path.chmod(0o755)

    def shell(self, body, **env):
        self.out.write_text("")
        return subprocess.run(["bash", "-ec", body], capture_output=True, text=True, cwd=self.root,
                              env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}",
                                   "GITHUB_OUTPUT": str(self.out), "RUNNER_TEMP": str(self.root),
                                   "AGENT_TEMPDIRECTORY": str(self.root), **env})

    def test_default_branch_pushes_seed_both_precommit_starters(self):
        gh = load("templates/github-actions/precommit.yml")
        self.assertIn("push", gh["on"])
        self.assertIn("**", gh["on"]["push"]["branches"])
        azure = load("templates/azure-devops/precommit.yml")
        self.assertIn("*", azure["trigger"]["branches"]["include"])

    def test_shared_baseline_steps_stay_in_sync(self):
        lanes = ["precommit", "commit", "commit-monorepo"]
        github, azure = set(), set()
        for lane in lanes:
            steps = load(f".github/workflows/{lane}.yml")["jobs"][lane.split("-")[0]]["steps"]
            github.add(next(step["run"] for step in steps if step.get("id") == "baseline"))
        for path in (ROOT / "templates/azure-devops").rglob("*commit.yml"):
            steps = load(path)["steps"]
            azure.add(next(step["bash"] for step in steps if step.get("displayName") == "Find previous coverage build"))
        self.assertEqual(len(github), 1)
        self.assertEqual(len(azure), 1)

    def test_github_selects_the_correct_artifact_and_checks_identity(self):
        self.stub("gh", r'''
case "$*" in
  "api repos/o/r --jq .default_branch") echo "release/main" ;;
  *"workflows/pr.yml/runs?branch=release%2Fmain&event=push&status=success"*) echo "$RUNS" ;;
  *"runs/20/artifacts?name=$EXPECTED") echo '{"artifacts":[]}' ;;
  *"runs/10/artifacts?name=$EXPECTED") echo "$FILES" ;;
  "run download 10 -R o/r --name $EXPECTED --dir "*) printf '%s' "$REPORT" > "${@: -1}/combined-evidence.json" ;;
  *) exit 9 ;;
esac
''')
        for lane in ["precommit", "commit", "commit-monorepo"]:
            steps = load(f".github/workflows/{lane}.yml")["jobs"][lane.split("-")[0]]["steps"]
            fetch = next(step for step in steps if step.get("id") == "baseline")
            app = "web" if lane == "commit-monorepo" else ""
            name = "commit-evidence-web-abc-2" if app else f"{lane}-evidence-abc"
            self.assertEqual(fetch["env"]["LANE"], lane.split("-")[0])
            self.assertEqual(fetch["env"]["APP"], "${{ inputs.app-id }}" if app else "")
            self.assertNotIn("test-cmd", fetch["if"])
            env = dict(REPO="o/r", APP=app, EXPECTED=name, LANE=fetch["env"]["LANE"],
                       GITHUB_WORKFLOW_REF="o/r/.github/workflows/pr.yml@refs/heads/topic", GITHUB_RUN_NUMBER="3",
                       RUNS=json.dumps({"workflow_runs": [
                           {"id": 10*i, "head_sha": "abc", "run_attempt": 2, "run_number": i} for i in [3, 1, 2]]}),
                       FILES=json.dumps({"artifacts": [{"name": name, "expired": False}]}),
                       REPORT=json.dumps({"passed": True, "repo": {"commitSha": "abc", "appId": app},
                                          "coverageByLanguage": {"go": 60}}))
            for case, overrides, want in [
                ("valid", {}, "download"),
                ("bootstrap", {"RUNS": '{"workflow_runs":[]}'}, "seed"),
                ("no measurements", {"REPORT": json.dumps({"passed": True, "repo": {"commitSha": "abc", "appId": app}})}, "seed"),
                ("wrong app", {"REPORT": env["REPORT"].replace('"appId": "' + app + '"', '"appId":"other"')}, "fail"),
                ("bad measurement", {"REPORT": env["REPORT"].replace('{"go": 60}', 'false')}, "fail"),
                ("corrupt", {"REPORT": "{}{}"}, "fail"),
                ("api error", {"RUNS": "not json"}, "fail"),
            ]:
                with self.subTest(lane=lane, case=case):
                    result = self.shell(fetch["run"], **{**env, **overrides})
                    output = self.out.read_text()
                    if want == "fail":
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(output, "")
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        if want == "seed":
                            self.assertEqual(output, "file=\n")
                            self.assertIn("::warning::", result.stdout)
                        else:
                            self.assertEqual(Path(output.strip().split("=", 1)[1]).read_text(), env["REPORT"])

    def test_azure_selects_previous_build_and_forwards_only_matching_evidence(self):
        self.stub("curl", r'''
[[ "$*" == *"definitions=17"* && "$*" == *"branchName=refs/heads/main"* && "$*" == *"resultFilter=succeeded"* ]] || exit 2
echo "$BUILDS"
''')
        sha = "a" * 40
        env = dict(SYSTEM_COLLECTIONURI="https://example.test/", SYSTEM_TEAMPROJECTID="project",
                   SYSTEM_DEFINITIONID="17", SYSTEM_ACCESSTOKEN="", BUILD_BUILDID="6",
                   COVERAGE_BRANCH="refs/heads/main", COVERAGE_GATE="gate", COVERAGE_TOLERANCE="1.0")
        for path in (ROOT / "templates/azure-devops").rglob("*commit.yml"):
            steps = {step.get("displayName"): step for step in load(path)["steps"]}
            fetch = steps["Find previous coverage build"]["bash"]
            download = steps["Fetch coverage baseline"]["inputs"]
            self.assertEqual(download["pipelineId"], "$(CicdBaselineBuild)")
            self.assertEqual(download["artifactName"], f"{path.stem}-evidence-$(CicdBaselineSha)")
            self.assertEqual(download["itemPattern"], "combined-evidence.json")
            with self.subTest(path=path):
                self.assertNotEqual(self.shell(fetch, **env, BUILDS="invalid").returncode, 0)
                seed = self.shell(fetch, **env, BUILDS='{"value":[]}')
                self.assertEqual(seed.returncode, 0, seed.stderr)
                self.assertNotIn("CicdBaselineBuild]", seed.stdout)
                builds = [{"id": i, "sourceVersion": sha, "reason": "pullRequest" if i == 5 else "individualCI"}
                          for i in [3, 6, 4, 5]]
                result = self.shell(fetch, **env, BUILDS=json.dumps({"value": builds}))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("CicdBaselineBuild]4\n", result.stdout)
                args = steps[f"Run {path.stem} composite"]["bash"]
                body = 'extra=()\n' + args[args.index('if [[ -n "${COVERAGE_GATE:-}"'):].split("\nfi\n", 1)[0] + '\nfi\nprintf "%s\\n" "${extra[@]}"'
                file = self.root / "combined-evidence.json"
                for actual in [sha, "wrong"]:
                    file.write_text(json.dumps({"passed": True, "repo": {"commitSha": actual}, "coverageByLanguage": {"go": 65}}))
                    run = self.shell(body, **env, CICDBASELINESHA=sha, CICDBASELINEDIR=str(self.root), CICDBASELINEBUILD="4")
                    self.assertEqual(run.returncode == 0, actual == sha, run.stderr)
                    if actual == sha:
                        self.assertEqual(run.stdout.splitlines(), ["--coverage-gate", "gate", "--tolerance", "1.0", "--baseline", str(file)])

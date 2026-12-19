"""The release guard must observe all dispatched exercises on the same candidate."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from scripts import consumer_guard as guard


ROOT = Path(__file__).resolve().parents[2]
SHA = "a" * 40
OWNER = "example-org"
TARGETS = {
    ".NET": {"repo": "example-one", "cases": ["first"]},
    "Node": {"repo": "example-two", "cases": ["second"]},
    "Monorepo": {"repo": "example-three", "cases": ["blue", "green"]},
}


def successful_run():
    return {"id": 13, "event": "workflow_dispatch", "run_attempt": 1,
            "path": ".github/workflows/release-check.yml", "head_branch": "main",
            "repository": {"full_name": "example-org/example-three", "private": True},
            "display_title": "Exercise cicd " + SHA, "status": "completed", "conclusion": "success"}


def jobs():
    return {"total_count": 3, "jobs": [
        {"name": "discover", "status": "completed", "conclusion": "skipped"},
        {"name": "exercise (blue)", "status": "completed", "conclusion": "success"},
        {"name": "exercise (green)", "status": "completed", "conclusion": "success"},
    ]}


class RunVerification(unittest.TestCase):
    def inspect(self, run, page):
        with patch.object(guard, "api", side_effect=[run, page]):
            return guard.inspect_run("example-org/example-three", 13, SHA, ["blue", "green"], "main")

    def test_waits_for_final_metadata_on_the_same_dispatch(self):
        target = {"Monorepo": TARGETS["Monorepo"]}
        for title, expected in [("Exercise cicd " + SHA, "passed"),
                                ("Release checks", "unexpected run identity")]:
            with self.subTest(title=title):
                queued = dict(successful_run(), status="queued", conclusion=None,
                              display_title="Release checks")
                final = dict(successful_run(), display_title=title)
                responses = [{"workflow_run_id": 13}, queued, final, jobs()]
                with patch.object(guard, "api", side_effect=responses) as api, \
                        patch.object(guard.time, "sleep") as pause:
                    verdicts = guard.exercise(OWNER, SHA, target)
                self.assertEqual(verdicts, {"Monorepo": expected})
                pause.assert_called_once()
                self.assertEqual(api.call_args_list[1], api.call_args_list[2])
                self.assertEqual(api.call_count, 4 if expected == "passed" else 3)

    def test_exact_run_and_matrix(self):
        self.assertEqual(self.inspect(successful_run(), jobs()), "passed")
        for field, value in {
            "id": 99, "event": "schedule", "run_attempt": 2, "path": "another.yml",
            "head_branch": "topic", "repository": {"full_name": "example-org/other", "private": True},
            "display_title": "Exercise cicd " + "b" * 40, "status": "unknown",
        }.items():
            with self.subTest(field=field), self.assertRaises(guard.CheckError):
                self.inspect({**successful_run(), field: value}, jobs())

    def test_json_booleans_cannot_identify_an_attempt_or_count_jobs(self):
        for attempt in (True, 1.0):
            with self.subTest(attempt=attempt), self.assertRaises(guard.CheckError):
                self.inspect(dict(successful_run(), run_attempt=attempt), jobs())
        with patch.object(guard, "api", side_effect=[successful_run(), {
                "total_count": True, "jobs": jobs()["jobs"][1:2]}]), self.assertRaises(guard.CheckError):
            guard.inspect_run("example-org/example-three", 13, SHA, ["blue"], "main")

    def test_failed_cancelled_and_skipped_runs_and_jobs(self):
        for conclusion in ["failure", "cancelled", "skipped", "timed_out", "neutral", None]:
            with self.subTest(conclusion=conclusion):
                with self.assertRaises(guard.CheckError):
                    self.inspect({**successful_run(), "conclusion": conclusion}, jobs())
                page = jobs()
                page["jobs"][1]["conclusion"] = conclusion
                with self.assertRaises(guard.CheckError):
                    self.inspect(successful_run(), page)

    def test_missing_truncated_duplicate_or_replaced_matrix_cells(self):
        page = jobs()
        one_cell = page["jobs"][:2]
        for data in [{}, {"total_count": 0, "jobs": []}, {**page, "jobs": one_cell},
                     {"total_count": 2, "jobs": one_cell},
                     {**page, "jobs": one_cell + [one_cell[1]]},
                     {**page, "jobs": one_cell + [dict(one_cell[1], name="unrelated")]}]:
            with self.subTest(data=data), self.assertRaises(guard.CheckError):
                self.inspect(successful_run(), data)

    def test_dispatch_all_before_poll_and_use_returned_ids(self):
        answers = [{"workflow_run_id": n} for n in (11, 12, 13)]
        for run_id, target in enumerate(TARGETS.values(), start=11):
            run = successful_run()
            run["repository"]["full_name"] = OWNER + "/" + target["repo"]
            run["id"] = run_id
            cells = [dict(jobs()["jobs"][1], name=f"exercise ({c})") for c in target["cases"]]
            answers.extend([run, {"total_count": len(cells), "jobs": cells}])
        with patch.object(guard, "api", side_effect=answers) as api:
            outcomes = guard.exercise(OWNER, SHA, TARGETS)
        self.assertEqual(outcomes, dict.fromkeys(TARGETS, "passed"))
        calls = [call.args for call in api.call_args_list]
        for i, target in enumerate(TARGETS.values()):
            prefix = f"repos/{OWNER}/{target['repo']}/actions"
            self.assertEqual(calls[i], (prefix + "/workflows/release-check.yml/dispatches",
                                        {"ref": "main", "inputs": {"version": SHA}}))
            self.assertEqual(calls[3 + 2 * i], (prefix + f"/runs/{11 + i}",))
            self.assertEqual(calls[4 + 2 * i], (prefix + f"/runs/{11 + i}/attempts/1/jobs?per_page=100",))

    def test_no_retry_or_latest_run_fallback_on_ambiguous_dispatch(self):
        with patch.object(guard, "api", side_effect=[{}, {"workflow_run_id": True},
                                                     guard.CheckError("request failed")]) as api:
            results = guard.exercise(OWNER, SHA, TARGETS)
        self.assertEqual(api.call_count, 3)
        self.assertEqual(set(results), set(TARGETS))
        self.assertNotIn("passed", results.values())

    def test_running_then_timeout_preserves_other_results(self):
        now = 0

        def sleep(seconds):
            nonlocal now
            now += seconds

        with patch.object(guard, "dispatch", side_effect=[11, 12, 13]), \
                patch.object(guard, "inspect_run", side_effect=["passed", None, None]), \
                patch.object(guard.time, "monotonic", side_effect=lambda: now), \
                patch.object(guard.time, "sleep", side_effect=sleep), \
                patch.object(guard, "TIMEOUT", 1):
            self.assertEqual(guard.exercise(OWNER, SHA, TARGETS),
                             {".NET": "passed", "Node": "timed out", "Monorepo": "timed out"})


class Policy(unittest.TestCase):
    def invoke(self, mode, **values):
        out = io.StringIO()
        env = dict(MODE=mode, GH_TOKEN="test", GITHUB_REPOSITORY_OWNER=OWNER, CANDIDATE=SHA,
                   TARGETS=json.dumps(TARGETS))
        env.update(values)
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary"
            env["GITHUB_STEP_SUMMARY"] = str(summary)
            with patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out):
                status = guard.main()
            return status, out.getvalue(), summary.read_text() if summary.exists() else ""

    def test_required_fails_closed_advisory_warns_on_partial_or_failed_results(self):
        for result in [{}, {".NET": "passed", "Node": "passed"},
                       {**dict.fromkeys(TARGETS, "passed"), "Node": "timed out"}]:
            with patch.object(guard, "exercise", return_value=result):
                for mode in ("", "advisory"):
                    status, log, summary = self.invoke(mode)
                    self.assertEqual(status, 0)
                    self.assertIn("::warning::", log)
                    self.assertIn(SHA, summary)
                self.assertEqual(self.invoke("required")[0], 1)
        with patch.object(guard, "exercise", return_value=dict.fromkeys(TARGETS, "passed")):
            status, log, summary = self.invoke("required")
            self.assertEqual(status, 0)
            self.assertEqual(summary.count("— passed"), 3)
            self.assertNotIn("::warning::", log)

    def test_bad_inventory_or_missing_credentials_never_dispatch(self):
        with patch.object(guard, "api") as api:
            for options in [dict(GH_TOKEN=""), dict(TARGETS=""), dict(TARGETS="invalid"),
                            dict(TARGETS="{}"), dict(TARGETS=json.dumps({**TARGETS, ".NET": TARGETS["Node"]})),
                            dict(TARGETS=json.dumps(TARGETS).replace("example-one", "../other")),
                            dict(TARGETS=json.dumps(TARGETS).replace('["blue", "green"]', '["blue"]'))]:
                with self.subTest(options=options):
                    self.assertEqual(self.invoke("required", **options)[0], 1)
                    self.assertIn("::warning::", self.invoke("", **options)[1])
            self.assertEqual(self.invoke("typo")[0], 1)
            self.assertEqual(self.invoke("", CANDIDATE="main")[0], 1)
            api.assert_not_called()

    def test_ambiguous_inventory_cannot_choose_the_last_target(self):
        # Both values would parse as a valid inventory on their own.
        raw = json.dumps(TARGETS).replace('"repo": "example-one"', '"repo": "other", "repo": "example-one"')
        with patch.object(guard, "api") as api:
            for mode, expected in (("advisory", 0), ("required", 1)):
                status, log, summary = self.invoke(mode, TARGETS=raw)
                self.assertEqual(status, expected)
                self.assertIn("invalid inventory", summary)
                self.assertNotIn("example-one", log + summary)
            api.assert_not_called()

    def test_invalid_candidate_blocks_even_in_advisory_mode(self):
        with patch.object(guard, "api") as api:
            for candidate in ("0" * 40, "a" * 39, "A" * 40, "main"):
                with self.subTest(candidate=candidate):
                    self.assertEqual(self.invoke("advisory", CANDIDATE=candidate)[0], 1)
            api.assert_not_called()

    def test_conflicting_dispatch_ids_never_choose_a_run(self):
        response = subprocess.CompletedProcess([], 0, '{"workflow_run_id":11,"workflow_run_id":12}')
        with patch.object(subprocess, "run", return_value=response) as request:
            status, log, summary = self.invoke("required")
        self.assertEqual(status, 1)
        self.assertEqual(request.call_count, len(TARGETS))
        self.assertEqual(summary.count("GitHub request failed"), len(TARGETS))
        self.assertNotIn("workflow_run_id", log + summary)

    def test_api_diagnostics_stay_out_of_public_logs_and_summary(self):
        with patch.object(subprocess, "run", side_effect=[
                subprocess.CalledProcessError(1, ["gh", "example-one"], stderr="sensitive"),
                subprocess.CompletedProcess([], 0, "sensitive"),
                subprocess.TimeoutExpired(["gh", "example-three"], 30)]):
            status, log, summary = self.invoke("required")
        self.assertEqual(status, 1)
        self.assertEqual(summary.count("GitHub request failed"), 3)
        for private in ["sensitive", "example-", "blue", "green"]:
            self.assertNotIn(private, log + summary)

    def test_repo_names_are_masked_before_use_by_token_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            log = io.StringIO()
            with patch.dict(os.environ, TARGETS=json.dumps(TARGETS), GITHUB_OUTPUT=str(output)), \
                    contextlib.redirect_stdout(log):
                guard.prepare()
            self.assertEqual(output.read_text(), "repositories=example-one,example-two,example-three\n")
            self.assertEqual(log.getvalue().splitlines(),
                             ["::add-mask::" + target["repo"] for target in TARGETS.values()])


class ReleaseWiring(unittest.TestCase):
    def test_both_release_paths_run_guard_only_when_about_to_tag(self):
        for workflow, job, after in [("cd", "tag-and-release", "Deliver bumped pins by pull request"),
                                     ("release", "release", "Move to the merged tip")]:
            with self.subTest(workflow=workflow):
                path = ROOT / ".github/workflows" / (workflow + ".yml")
                steps = yaml.load(path.read_text(), Loader=yaml.BaseLoader)["jobs"][job]["steps"]
                names = [s.get("name") for s in steps]
                check = next(s for s in steps if s.get("id") == "consumers")
                tag = next(s for s in steps if s.get("run") == "bash scripts/ci/tag-candidate.sh")
                self.assertLess(names.index(after), steps.index(check))
                self.assertLess(steps.index(check), steps.index(tag))
                self.assertLess(steps.index(tag), names.index("Create GitHub release"))
                self.assertEqual(check["uses"], "./.github/actions/consumer-guard")
                self.assertEqual(check["with"]["mode"], "${{ vars.CICD_CONSUMER_GUARD }}")
                self.assertNotIn("continue-on-error", check)
                self.assertNotIn("check-release-candidate.py", path.read_text())
                self.assertEqual(check["if"], tag["if"])
                self.assertEqual(tag["if"], steps[names.index("Create GitHub release")]["if"])
                self.assertEqual(tag["env"]["CANDIDATE"], "${{ steps.consumers.outputs.candidate }}")

    def test_token_scoped_to_prepared_repositories_and_used_only_for_checks(self):
        path = ROOT / ".github/actions/consumer-guard/action.yml"
        action = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        prep, app, check = action["runs"]["steps"]
        self.assertIn("git rev-parse --verify HEAD", prep["run"])
        self.assertIn("scripts/consumer_guard.py prepare", prep["run"])
        self.assertEqual(app["with"]["repositories"], "${{ steps.prepare.outputs.repositories }}")
        self.assertIn("steps.prepare.outputs.repositories != ''", app["if"])
        self.assertEqual(app["with"]["permission-actions"], "write")
        self.assertEqual(check["env"]["GH_TOKEN"], "${{ steps.app.outputs.token }}")
        self.assertEqual(check["env"]["CANDIDATE"], action["outputs"]["candidate"]["value"])
        self.assertEqual(check["env"]["MODE"], "${{ inputs.mode }}")
        self.assertNotIn("continue-on-error", check)


class TagCandidate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "--bare", "origin.git")
        self.git("init", "-b", "main", "work")
        self.root /= "work"
        self.git("config", "user.name", "Release test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "commit.gpgSign", "false")
        self.git("config", "tag.gpgSign", "false")
        self.git("remote", "add", "origin", "../origin.git")
        self.git("commit", "-m", "initial", "--allow-empty")
        self.git("push", "origin", "main")
        self.candidate = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, text=True, capture_output=True,
                              check=True).stdout.strip()

    def tag(self):
        return subprocess.run(["bash", ROOT / "scripts/ci/tag-candidate.sh"], cwd=self.root,
                              env=dict(os.environ, VERSION="1.2.3", CANDIDATE=self.candidate),
                              text=True, capture_output=True)

    def test_tags_the_inspected_candidate(self):
        run = self.tag()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.git("ls-remote", "--tags", "origin"),
                         self.candidate + "\trefs/tags/v1.2.3")

    def test_refuses_remote_movement_during_consumer_checks(self):
        self.git("commit", "-m", "advanced", "--allow-empty")
        self.git("push", "origin", "main")
        self.git("checkout", "--detach", self.candidate)
        self.assertNotEqual(self.tag().returncode, 0)
        self.assertEqual(self.git("tag"), "")
        self.assertEqual(self.git("ls-remote", "--tags", "origin"), "")

    def test_refuses_local_movement(self):
        self.git("commit", "-m", "advanced", "--allow-empty")
        self.assertNotEqual(self.tag().returncode, 0)
        self.assertEqual(self.git("tag"), "")

    def test_unreachable_remote_refuses_tag_without_logging_its_url(self):
        self.git("remote", "set-url", "origin", "../missing.example")
        run = self.tag()
        self.assertNotEqual(run.returncode, 0)
        self.assertNotIn("missing.example", run.stdout + run.stderr)
        self.assertEqual(self.git("tag"), "")

    def test_conflicting_remote_tag_is_never_replaced(self):
        self.git("commit", "-m", "other", "--allow-empty")
        other = self.git("rev-parse", "HEAD")
        self.git("push", "origin", "HEAD:refs/tags/v1.2.3")
        self.git("checkout", "--detach", self.candidate)
        self.assertNotEqual(self.tag().returncode, 0)
        self.assertEqual(self.git("ls-remote", "--tags", "origin"), other + "\trefs/tags/v1.2.3")

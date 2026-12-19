"""Exercise the merged release candidate in independently maintained repositories."""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

if __package__:
    from ._candidate import unique_object, valid_sha
else:
    from _candidate import unique_object, valid_sha


WORKFLOW = "release-check.yml"
# Only these public scenario labels ever appear in the release log.
SCENARIOS = {".NET": 1, "Node": 1, "Monorepo": 2}
TIMEOUT = 45 * 60


class CheckError(Exception):
    """Only raise with fixed, public messages. API responses can identify targets."""


def parse_targets(raw):
    try:
        targets = json.loads(raw, object_pairs_hook=unique_object)
    except ValueError:
        raise CheckError("invalid inventory") from None
    if not isinstance(targets, dict) or targets.keys() != SCENARIOS.keys():
        raise CheckError("incomplete inventory")
    seen = set()
    for label, count in SCENARIOS.items():
        target = targets[label]
        if not isinstance(target, dict) or target.keys() != {"repo", "cases"}:
            raise CheckError("invalid target")
        repo, cases = target["repo"], target["cases"]
        if (not isinstance(repo, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", repo)
                or repo.lower() in seen):
            raise CheckError("invalid or duplicate repository")
        seen.add(repo.lower())
        if (not isinstance(cases, list) or len(cases) != count
                or any(not isinstance(c, str) or not re.fullmatch(r"[\w.-]+", c) for c in cases)
                or len(set(cases)) != count):
            raise CheckError("invalid scenarios")
    return targets


def api(path, body=None):
    cmd = ["gh", "api", "--hostname", "github.com", "-H",
           "X-GitHub-Api-Version: 2026-03-10", path]
    if body is not None:
        cmd.extend(["--method", "POST", "--input", "-"])
    try:
        result = subprocess.run(cmd, input=json.dumps(body) if body else None, text=True,
                                capture_output=True, check=True, timeout=30)
        data = json.loads(result.stdout, object_pairs_hook=unique_object)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise CheckError("GitHub request failed") from None
    if not isinstance(data, dict):
        raise CheckError("unexpected GitHub response")
    return data


def dispatch(repo, candidate, ref):
    data = api(f"repos/{repo}/actions/workflows/{WORKFLOW}/dispatches",
               {"ref": ref, "inputs": {"version": candidate}})
    run_id = data.get("workflow_run_id")
    if type(run_id) is not int or run_id < 1:
        raise CheckError("dispatch did not return a run ID")
    return run_id


def inspect_run(repo, run_id, candidate, cases, ref):
    path = f"repos/{repo}/actions/runs/{run_id}"
    run = api(path)
    # GitHub can still be populating the run metadata while it queues work.
    # Poll the exact dispatch URL and validate the completed snapshot in full.
    if run.get("status") in {"queued", "in_progress", "requested", "waiting", "pending"}:
        return None
    expected = {"id": run_id, "run_attempt": 1, "event": "workflow_dispatch",
                "head_branch": ref, "path": f".github/workflows/{WORKFLOW}",
                "display_title": f"Exercise cicd {candidate}"}
    source = run.get("repository")
    if (type(run.get("id")) is not int or type(run.get("run_attempt")) is not int
            or any(run.get(key) != value for key, value in expected.items())
            or not isinstance(source, dict) or source.get("private") is not True
            or source.get("full_name") != repo):
        raise CheckError("unexpected run identity")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise CheckError("run did not succeed")

    # A skipped matrix can yield an overall successful run. Require the exact
    # exercise jobs from the dispatched attempt, including both monorepo cells.
    data = api(f"{path}/attempts/1/jobs?per_page=100")
    jobs = data.get("jobs")
    if not isinstance(jobs, list) or type(data.get("total_count")) is not int or data["total_count"] != len(jobs):
        raise CheckError("incomplete job list")
    remaining = {f"exercise ({case})" for case in cases}
    for job in jobs:
        if not isinstance(job, dict) or not isinstance(job.get("name"), str):
            raise CheckError("invalid job")
        name = job["name"]
        if name == "discover" and job.get("conclusion") == "skipped":
            continue
        if (name not in remaining or job.get("status") != "completed"
                or job.get("conclusion") != "success"):
            raise CheckError("unexpected or unsuccessful job")
        remaining.remove(name)
    if remaining:
        raise CheckError("missing exercise job")
    return "passed"


def exercise(owner, candidate, targets, ref="main"):
    deadline = time.monotonic() + TIMEOUT
    results, pending = {}, {}
    # Dispatch every target before waiting on any of them. Never retry a POST
    # whose response was lost or guess which of several runs belongs to us.
    for label, target in targets.items():
        repo = owner + "/" + target["repo"]
        try:
            run_id = dispatch(repo, candidate, ref)
            pending[label] = (repo, run_id, target["cases"])
            print(f"{label} dispatched", flush=True)
        except CheckError as error:
            results[label] = str(error)

    while pending and time.monotonic() < deadline:
        for label, (repo, run_id, cases) in list(pending.items()):
            if time.monotonic() >= deadline:
                break
            try:
                verdict = inspect_run(repo, run_id, candidate, cases, ref)
            except CheckError as error:
                verdict = str(error)
            if verdict:
                results[label] = verdict if time.monotonic() < deadline else "timed out"
                del pending[label]
        if pending:
            time.sleep(max(0, min(20, deadline - time.monotonic())))
    results.update(dict.fromkeys(pending, "timed out"))
    return results


def prepare():
    # The token action prints individual repository names. GitHub only masks
    # the whole JSON secret automatically. Mask each validated name first.
    try:
        targets = parse_targets(os.environ.get("TARGETS", ""))
    except CheckError:
        return  # The verdict step reports configuration errors in both modes.
    repos = [target["repo"] for target in targets.values()]
    for repo in repos:
        print(f"::add-mask::{repo}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("repositories=" + ",".join(repos), file=out)


def main():
    mode = os.environ.get("MODE") or "advisory"
    candidate = os.environ.get("CANDIDATE", "")
    if mode not in {"advisory", "required"} or not valid_sha(candidate):
        print("::error::Invalid consumer guard mode or candidate SHA")
        return 1
    try:
        if not os.environ.get("TARGETS"):
            raise CheckError("inventory not configured")
        targets = parse_targets(os.environ["TARGETS"])
        if not os.environ.get("GH_TOKEN"):
            raise CheckError("GitHub App token unavailable")
        results = exercise(os.environ["GITHUB_REPOSITORY_OWNER"], candidate, targets)
    except CheckError as error:
        results = dict.fromkeys(SCENARIOS, str(error))

    passed = all(results.get(label) == "passed" for label in SCENARIOS)
    lines = [f"### Consumer checks ({mode})", "", f"Candidate `{candidate}`", ""]
    for label in SCENARIOS:
        lines.append(f"- {label} — {results.get(label, 'no result')}")
    report = "\n".join(lines)
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print(report, file=summary)
    if not passed:
        if mode == "required":
            print("::error::Consumer checks incomplete or failed. Release blocked.")
            return 1
        print("::warning::Consumer checks incomplete or failed. Advisory release may proceed.")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    else:
        sys.exit(main())

"""Validate four synthetic sandbox handoffs against one exact candidate revision."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import tarfile
import zipfile

if __package__:
    from ._candidate import unique_object, valid_sha
else:
    from _candidate import unique_object, valid_sha


verify = runpy.run_path(str(Path(__file__).with_name("verify-build-artifact.py")))["verify"]
# A required step is named by the collector, even when it did not run.
PROFILES = {
    "portal": (("precommit", "commit"), ("database-test",)),
    "extension": (("source",), ("npm-ci", "test", "chromium", "firefox")),
    "scheduler": (("commit",), ("prepare", "test", "cobertura", "build")),
    "planner": (("commit",), ("test", "json-coverage", "build", "simulated-host")),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path, expected_digest=None):
    require(path.is_file() and not path.is_symlink(), f"missing {path.name}")
    raw = path.read_bytes()
    if expected_digest is not None:
        require(hashlib.sha256(raw).hexdigest() == expected_digest, "evidence checksum mismatch")
    doc = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(doc, dict), f"expected object in {path.name}")
    return doc


def successful_tests(counts):
    return (isinstance(counts, dict) and type(counts.get("passed")) is int and counts["passed"] > 0
            and type(counts.get("failed")) is int and counts["failed"] == 0)


def inspect_zip(source, required):
    with zipfile.ZipFile(source) as bundle:
        for name in required:
            entries = [item for item in bundle.infolist() if item.filename == name]
            require(len(entries) == 1 and entries[0].file_size > 0, f"missing or duplicate {name}")
        require(bundle.testzip() is None, "corrupt ZIP")


def inspect_archive(profile, bundle, result):
    payload = verify(bundle, repo=result["repoUrl"], commit=result["sourceSha"],
                     branch=result["branch"], run_url=result["runUrl"])
    require(payload.name == "application.tar.gz", "expected an archive")
    with tarfile.open(payload, "r:gz") as archive:
        files = {}
        for item in archive:
            if item.isfile() and item.size:
                name = item.name.removeprefix("./")
                require(name not in files, f"duplicate file {name}")
                files[name] = item
        if profile == "scheduler":
            require({"api/App.dll", "web/index.html"} <= files.keys(), "API or client missing")
        else:
            solutions = [entry for name, entry in files.items()
                         if re.fullmatch(r"solution-\d+\.\d+\.\d+\.zip", name)]
            require(len(solutions) == 1, "expected one versioned solution ZIP")
            inspect_zip(io.BytesIO(archive.extractfile(solutions[0]).read()), ["solution.xml", "web/app.js"])


def check_call(directory, profile, lane, result, candidate):
    call = result["calls"][lane]
    require(call["conclusion"] == "success", f"{lane} did not succeed")
    require(call["moduleSha"] == candidate, f"{lane} loaded another module revision")
    if lane != "source":
        require(call["workflowSha"] == candidate, f"{lane} loaded another workflow revision")
    filename = "source.json" if lane == "source" else "combined-evidence.json"
    require(isinstance(call["evidenceSha256"], str), f"{lane} missing evidence checksum")
    evidence = read(directory / filename, call["evidenceSha256"])
    # Optional skips can outrank clean rows in the aggregate. Check each
    # required test, coverage and source row below.
    repo = evidence["repo"]
    require(repo["commitSha"] == result["sourceSha"] and repo["repoUrl"] == result["repoUrl"]
            and repo["branch"] == result["branch"], "evidence from another source")
    require(evidence["passed"] is True and evidence["outcome"] in ("CLEAN", "FINDINGS", "SKIPPED"),
            f"{lane} verdict failed or work did not run")
    rows = evidence["sources"]
    require(isinstance(rows, list) and rows and all(
        row["passed"] is True and row["outcome"] in ("CLEAN", "FINDINGS", "SKIPPED")
        for row in rows), "absent or failed source checks")
    if lane == "source":
        require(evidence["tool"]["name"] == "security-source" and
                any(row.get("scope") == "security-source" and row["outcome"] != "SKIPPED"
                    for row in rows), "missing standalone source evidence")
        return
    run = evidence["run"]
    require(evidence["tool"]["name"] == "cicd-evidence" and run["url"] == result["runUrl"]
            and type(run["attempt"]) is int and run["attempt"] == result["attempt"],
            "expected combined evidence from this run attempt")
    if profile == "portal":
        no_artifact = [row for row in rows if row.get("tool") == "artifact-attestation"]
        if lane == "commit":
            require(len(no_artifact) == 1 and no_artifact[0]["outcome"] == "SKIPPED",
                    "missing source-only commit attestation")
        else:
            require(not no_artifact, "commit evidence substituted for precommit")
    languages = {"portal": ["dotnet", "node"], "scheduler": ["dotnet"], "planner": ["node"]}[profile]
    tests = [row for row in rows if row.get("concern") == "tests" and row.get("tool") == "byo-test"]
    require(len(tests) == len(languages) and all(row["outcome"] == "CLEAN" for row in tests),
            f"{lane} missing or skipped test leg")
    for lang in languages:
        require(successful_tests(evidence["testsByLanguage"][lang]), f"no passing {lang} tests")
    if profile != "portal":
        lang = languages[0]
        percent = evidence["coverageByLanguage"][lang]
        lines = evidence["coverageLinesByLanguage"][lang]
        require(type(percent) in (float, int) and 0 <= percent <= 100 and type(lines) is int and lines > 0
                and any(row.get("concern") == "coverage" and row["outcome"] == "CLEAN" for row in rows),
                f"{lang} coverage missing or skipped")
        inspect_archive(profile, directory, result)


def check_profile(directory, profile, candidate):
    lanes, required = PROFILES[profile]
    result = read(directory / "result.json")
    require(result["profile"] == profile and result["candidateSha"] == candidate,
            "wrong profile or candidate SHA")
    require(valid_sha(result["sourceSha"]) and result["repoUrl"] and result["branch"]
            and type(result["attempt"]) is int and result["attempt"] > 0
            and re.fullmatch(re.escape(result["repoUrl"]) + r"/actions/runs/[1-9]\d*", result["runUrl"]),
            "invalid sandbox run identity")
    require(result["conclusion"] == "success", "sandbox run did not succeed")
    checks = result["checks"]
    for name in required:
        require(checks.get(name) == "success", f"{name} missing or unsuccessful")
    require(all(status == "success" for status in checks.values()), "unsuccessful sandbox check")
    require(isinstance(result["calls"], dict) and set(result["calls"]) == set(lanes), "wrong set of cicd calls")
    for lane in lanes:
        check_call(directory / lane, profile, lane, result, candidate)
    if profile == "extension":
        require(successful_tests(result["tests"]), "no passing extension tests")
        for browser in ("chromium", "firefox"):
            inspect_zip(directory / (browser + ".zip"), ["manifest.json", "extension.js"])
    return result["repoUrl"]

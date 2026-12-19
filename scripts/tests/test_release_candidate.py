"""Rehearse downloaded sandbox results. These fixtures never authorize a release."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile


CHECK = Path(__file__).parents[1] / "check-release-candidate.py"
CANDIDATE = "1" * 40
SOURCE = "2" * 40
PASSED = {"total": 1, "passed": 1, "failed": 0, "skipped": 0}


def write(path, data):
    path.write_text(json.dumps(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package(*names):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in names:
            archive.writestr(name, "fixture")
    return buf.getvalue()


def bundle(directory, result, repo, digest, files):
    payload = directory / "application.tar.gz"
    with tarfile.open(payload, "w:gz") as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    write(directory / "artifact-manifest.json", {
        "schemaVersion": "1.0", "repo": repo, "runUrl": result["runUrl"], "passed": True,
        "evidenceSha256": digest, "artifacts": [{
            "kind": "archive", "path": payload.name,
            "sha256": hashlib.sha256(payload.read_bytes()).hexdigest(),
        }],
    })


class CandidateCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profile("portal", ["database-test"], ["precommit", "commit"], ["dotnet", "node"])
        self.profile("extension", ["npm-ci", "test", "chromium", "firefox"], ["source"], [])
        self.profile("scheduler", ["prepare", "test", "cobertura", "build"], ["commit"], ["dotnet"])
        self.profile("planner", ["test", "json-coverage", "build", "simulated-host"], ["commit"], ["node"])

    def profile(self, name, checks, lanes, languages):
        root = self.root / name
        url = "https://example.test/" + name
        result = dict(profile=name, conclusion="success", checks=dict.fromkeys(checks, "success"),
                      candidateSha=CANDIDATE, sourceSha=SOURCE, repoUrl=url, branch="main",
                      runUrl=url + "/actions/runs/42", attempt=2, calls={})
        repo = dict(repoUrl=url, branch="main", commitSha=SOURCE)
        for lane in lanes:
            directory = root / lane
            directory.mkdir(parents=True)
            call = dict(moduleSha=CANDIDATE, conclusion="success")
            result["calls"][lane] = call
            rows = []
            evidence = dict(repo=repo, passed=True, outcome="CLEAN", sources=rows)
            if lane == "source":
                evidence["tool"] = {"name": "security-source"}
                rows.append(dict(scope="security-source", passed=True, outcome="CLEAN"))
                result["tests"] = PASSED
                for target in ("chromium", "firefox"):
                    (root / (target + ".zip")).write_bytes(package("manifest.json", "extension.js"))
                call["evidenceSha256"] = write(directory / "source.json", evidence)
                continue
            call["workflowSha"] = CANDIDATE
            evidence.update(tool={"name": "cicd-evidence"}, run=dict(url=result["runUrl"], attempt=2),
                            testsByLanguage=dict.fromkeys(languages, PASSED))
            for lang in languages:
                rows.append(dict(tool="byo-test", scope=lang, concern="tests", outcome="CLEAN", passed=True))
            if name == "portal":
                evidence["outcome"] = "SKIPPED"
                rows.append(dict(concern="coverage", outcome="SKIPPED", passed=True))
                if lane == "commit":
                    rows.append(dict(tool="artifact-attestation", outcome="SKIPPED", passed=True))
            else:
                rows.append(dict(concern="coverage", outcome="CLEAN", passed=True))
                evidence.update(coverageByLanguage={lang: 75}, coverageLinesByLanguage={lang: 4})
            digest = write(directory / "combined-evidence.json", evidence)
            call["evidenceSha256"] = digest
            if name == "scheduler":
                bundle(directory, result, repo, digest, {"api/App.dll": b"api", "web/index.html": b"app"})
            if name == "planner":
                bundle(directory, result, repo, digest,
                       {"solution-1.0.0.zip": package("solution.xml", "web/app.js")})
        write(root / "result.json", result)

    def invoke(self, sha=CANDIDATE):
        return subprocess.run([sys.executable, CHECK, "--results", self.root, "--candidate", sha],
                              text=True, capture_output=True)

    def test_complete_rehearsal_and_incomplete_set(self):
        run = self.invoke()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count(" passed"), 4)
        self.assertIn("Offline rehearsal only", run.stdout)
        for invalid in ("main", "0" * 40, "A" * 40, "a" * 39):
            self.assertEqual(self.invoke(invalid).returncode, 2)
        self.assertEqual(self.invoke(SOURCE).returncode, 1)
        (self.root / "extension/result.json").unlink()
        self.assertEqual(self.invoke().returncode, 1)

    def test_negative_controls(self):
        for profile, key, value, reason in [
            ("scheduler", "checks.build", "failure", "build"),
            ("planner", "checks.test", "skipped", "test"),
            ("portal", "calls.commit.moduleSha", "v1.0.0", "module"),
            ("scheduler", "calls.commit.workflowSha", SOURCE, "workflow"),
            ("portal", "calls.precommit.conclusion", "cancelled", "precommit"),
            ("extension", "sourceSha", CANDIDATE, "another source"),
            ("extension", "tests.passed", 0, "extension tests"),
            ("planner", "attempt", 3, "attempt"),
            ("scheduler", "calls.commit.evidenceSha256", None, "checksum"),
            ("scheduler", "calls.commit.evidenceSha256", "0" * 64, "checksum"),
        ]:
            with self.subTest(key=key):
                path = self.root / profile / "result.json"
                original = path.read_bytes()
                doc = obj = json.loads(original)
                *parts, last = key.split(".")
                for part in parts:
                    obj = obj[part]
                obj[last] = value
                write(path, doc)
                run = self.invoke()
                self.assertEqual(run.returncode, 1)
                self.assertIn(reason, run.stderr)
                path.write_bytes(original)

    def test_required_evidence_cannot_be_skipped_or_empty(self):
        for profile, lane, reason, change in [
            ("portal", "commit", "node tests", lambda e: e["testsByLanguage"]["node"].update(passed=0)),
            ("portal", "commit", "attestation", lambda e: e["sources"].pop()),
            ("portal", "precommit", "test leg", lambda e: e["sources"][0].update(outcome="SKIPPED")),
            ("scheduler", "commit", "coverage", lambda e: e["coverageLinesByLanguage"].update(dotnet=0)),
            ("extension", "source", "standalone", lambda e: e["sources"][0].update(outcome="SKIPPED")),
        ]:
            with self.subTest(profile=profile, reason=reason):
                root = self.root / profile
                path = root / lane / ("source.json" if lane == "source" else "combined-evidence.json")
                receipt = root / "result.json"
                before, original = path.read_bytes(), receipt.read_bytes()
                data, report = json.loads(before), json.loads(original)
                change(data)
                report["calls"][lane]["evidenceSha256"] = write(path, data)
                write(receipt, report)
                run = self.invoke()
                self.assertEqual(run.returncode, 1)
                self.assertIn(reason, run.stderr)
                path.write_bytes(before)
                receipt.write_bytes(original)

    def test_bad_packages_and_duplicate_fields(self):
        (self.root / "extension/firefox.zip").write_bytes(package("manifest.json"))
        (self.root / "planner/commit/application.tar.gz").write_bytes(b"changed")
        (self.root / "portal/result.json").write_text('{"calls":{},"calls":{}}')
        directory = self.root / "scheduler/commit"
        doc = json.loads((directory / "artifact-manifest.json").read_text())
        bundle(directory, doc, doc["repo"], doc["evidenceSha256"], {"api/App.dll": b"api"})
        run = self.invoke()
        self.assertEqual(run.returncode, 1)
        for message in ("extension.js", "checksum mismatch", "duplicate field", "API or client missing"):
            self.assertIn(message, run.stderr)

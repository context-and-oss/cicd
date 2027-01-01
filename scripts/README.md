# scripts/

The repository's checks, release machinery and generators. Python helpers
use the standard library. The workflow tests also import PyYAML.
External tools include Git and Bash for repository helpers, `gh` for release/API checks,
Go and golangci-lint for Go validation, Node.js 18+ for proxy loopback tests,
and Dagger plus a running Docker daemon for module development and behavioural
smokes. Evidence and release shell helpers also use jq. See
[CONTRIBUTING.md](../CONTRIBUTING.md#prerequisites); no Python dependency install
substitutes for these executables.

Convention: `check-<name>.py` is a command-line entry point and `<name>.py`
beside it is the importable logic, tested under `tests/`. Every check answers
with three exit codes: 0 is a pass, 1 is a finding, and 2 means the question
could not be asked (a tool missing, a network call failed). 2 is never a pass,
and no check has an override flag. `make` targets wrap the common ones; `make
help` lists them.

## Repository checks

| Script | Logic | What it refuses |
|--------|-------|-----------------|
| `check-repo-surface.py` | `repo_surface.py`, `repo-inventory.json` | A declared path that is missing, a broken local link, an unreachable guide or module README, cicd pins that disagree, a documented Dagger command that does not exist, an active document nobody declared, a workflow action the Actions policy would block |
| `check-workflow-pins.py` | `_pin_targets.py` | The release-blocking subset of the above: pins and commands in the consumer-facing workflows and templates |
| `check-runtime-image-pins.py` | `runtime_images.py`, `runtime-images.json` | A container image cicd selects on its own behalf that is not digest-pinned, declared and covered by a Renovate group (ADR-004) |
| `check-ado-templates.py` | `ado_templates.py` | An Azure DevOps template that does not gate, leaks a credential, or splices a `$(VAR)` macro into a shell line |
| `check-capsules.py` | `capsules.py` | A capsule whose YAML the policy engine cannot parse, or a capsule number claimed twice |
| `check-go-format.py` | `go_format.py` | A tracked Go file gofmt would rewrite, or a gofmt that could not run |
| `check-commit-subjects.py` | `commit_subjects.py` | A commit subject git-cliff would silently drop from the release notes |
| `check-hooks-installed.py` | | A clone where `git push` would run no pre-push hook (`make check-hooks`; `make install-hooks` fixes it) |
| `test-module-units.sh` | | The only module-unit runner: every module's `-tags unit_test` suite, failing when a module with tests runs zero |
| `tests/` | | The unit tests for every `*.py` here: `python3 -m unittest discover -s scripts/tests -t .` |

## The release pipeline

| Script | Logic | What it does |
|--------|-------|--------------|
| [Consumer guard](../.github/actions/consumer-guard/action.yml) | `consumer_guard.py` | Dispatches three repositories for the merged SHA and checks all four exercise jobs. [Configure advisory or required mode](../CONTRIBUTING.md#consumer-checks-before-tagging) |
| `ci/tag-candidate.sh` | | Refuses to tag if either the local checkout or remote `main` has moved since the guard captured the candidate |
| `check-release-candidate.py` | `release_candidate.py` | [Rehearses four synthetic profiles offline](#rehearse-a-candidate-offline) without dispatching jobs or authorizing a tag |
| `check-release-bump.py` | `release_bump.py` | Derives the required bump from `git log` and refuses when git-cliff disagrees |
| `check-release-gate.py` | `release_gate.py` | Asks GitHub whether a ruleset really requires `ci` on `main`, and whether a delivered release PR merged through it |
| `check-release-handoff.py` | `release_handoff.py` | Reports a `main` pinned to a version no tag names |
| `check-release-drift.py` | `release_drift.py` | Reports releasable commits no release has tagged, from outside the release pipeline |
| `bump-version.py` | | Rewrites every consumer-facing pin to a new tag (`make bump-templates VERSION=X.Y.Z`) |
| `ci/deliver-release-pins.sh` | | Delivers the pin bump to `main` by pull request and reports `pr-open`, `released`, `superseded` or `stale`; only `released` permits tagging, while `stale` verifies the successor handoff without tagging the moved tip |
| `ci/wait-for-release-merge.sh` | | Waits for that pull request to merge so the caller can tag |
| `ci/write-release-intent.py` | | Writes `specs/release-latest.md`, the intent artifact the release PR must carry |
| `ci/classify-push-rejection.sh` | | Decides whether a rejected push is worth retrying |

The doctrine behind these, with the incidents that earned each check, is in
[CLAUDE.md](../CLAUDE.md#the-release-pipeline) and the specs it links.

### Rehearse a candidate offline

Use this check to inspect retained evidence from synthetic projects.
The [hosted guard](../CONTRIBUTING.md#consumer-checks-before-tagging)
runs the commit module directly before the tag exists. Its three target
repositories do not need to produce this layout. A local pass cannot
replace a hosted result or change the configured release policy.

Run `python3 -m unittest scripts.tests.test_consumer_guard scripts.tests.test_release_candidate`
to exercise both paths locally. The tests use simulated dispatches, local
Git repositories and generated bundles.

For a trusted download, set `SHA` to the full 40-character cicd commit and
`DIR` to the parent of the four profile directories. Run
`python3 scripts/check-release-candidate.py --candidate "$SHA" --results "$DIR"`.
The checker reads the evidence and packages without extracting them.

Each directory below contains a `result.json` and one subdirectory per call.
The names describe the synthetic sandbox layout only.

| Directory | Calls | Required sandbox checks | Outputs to retain |
|---|---|---|---|
| `portal` | `precommit`, `commit` | `database-test` | Both languages in each report, with the no-artifact attestation on commit only |
| `extension` | `source` | `npm-ci`, `test`, `chromium`, `firefox` | `chromium.zip` and `firefox.zip` alongside the result, each containing `manifest.json` and `extension.js` |
| `scheduler` | `commit` | `prepare`, `test`, `cobertura`, `build` | .NET coverage and an archive containing `api/App.dll` and `web/index.html` |
| `planner` | `commit` | `test`, `json-coverage`, `build`, `simulated-host` | Node coverage and an archive containing a single `solution-X.Y.Z.zip` with `solution.xml` and `web/app.js` |

Record `profile` (the directory name), `candidateSha`, the sandbox's own
`sourceSha`, `repoUrl`, `branch`, `runUrl`, numeric `attempt`, `conclusion`,
`checks` (name to conclusion) and `calls` (call name to record). The extension
also records its own `tests` counts. Require `success` for every conclusion.
For each call retain `conclusion`, `moduleSha`, `workflowSha` (except for
standalone source) and the evidence file's hex `evidenceSha256`. Put
`combined-evidence.json` or standalone `source.json` in the call directory.
For archive calls put the entire verified build bundle there.

Collect revisions from the nested workflow and the module invocation.
Copying the requested SHA into the result would hide a released module
pin. The offline checker can compare these observations but cannot
authenticate their origin. Both paths reject all-zero commit IDs and
ambiguous JSON with duplicate fields.

## Generators and the inventory

| Script | What it does |
|--------|--------------|
| `repo-inventory.json` | The single defended manifest: modules, active documents, templates, workflows. `check-repo-surface.py` validates the tree against it and the Makefile reads it |
| `inventory-query.py` | Prints one field of the inventory, one entry per line, for shell and Make |
| `sync-schema.py` | Copies `src/internal/evidence/schema.go` into every module that embeds it (`make sync-schema`) |
| `sync-toolchain.py` | Regenerates every module copy of `src/internal/detect/toolchain.go` (`make sync-toolchain`) |
| `sync-concurrency.py` | Regenerates the module copies of the bounded scheduler |

A generated copy is guarded twice: the copies must agree with each other, and
the generator is re-run and diffed, because the drift that happens is both
copies agreeing while the canonical file moved.

## CI helpers and local runs

| Script | What it does |
|--------|--------------|
| `ci/dagger-develop.sh` | Exports the selected Go module’s SDK changeset, retrying only the failures a retry can fix, and says which kind it hit |
| `ci/classify-dagger-develop-failure.sh` | The classifier behind that retry |
| `ci/lint-modules.sh` | golangci-lint over every Dagger module in both build-tag sets (`make lint-modules`) |
| `cicd-prepush` | The local pre-push pipeline (`make prepush`): runs the precommit composite against this checkout |
| `check-doc-commands.sh` | Runs the fenced `sh` blocks a guide marks `# doc-test` as executable documentation, and fails a guide that has none |
| `commit-diff.sh` | Resolves the revision range the diff-scoped risk and intent gates read in the commit stage |
| `smoke-all.sh`, `smoke/` | The behavioural fixture smokes, one script per shape, run the way CI runs them (`make smoke`, needs Docker) |
| `verify-build-artifact.py` | For consumers: verifies a downloaded cicd bundle before importing or deploying its payload |

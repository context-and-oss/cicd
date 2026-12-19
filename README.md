# cicd

[![CI](https://github.com/context-and-oss/cicd/actions/workflows/ci.yml/badge.svg)](https://github.com/context-and-oss/cicd/actions/workflows/ci.yml)
[![CD](https://github.com/context-and-oss/cicd/actions/workflows/cd.yml/badge.svg)](https://github.com/context-and-oss/cicd/actions/workflows/cd.yml)
[![Latest release](https://img.shields.io/github/v/release/context-and-oss/cicd?sort=semver)](https://github.com/context-and-oss/cicd/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**cicd is a set of reusable checks for your code and the builds you ship.**
Run the same lint, test and security checks on your laptop and in continuous
integration (CI). [Dagger](https://dagger.io) runs the tools in containers,
so you can investigate a failed pull request locally without installing
each tool yourself.

Each check saves **evidence** in JSON. If a job fails, you can tell whether
a test broke, a finding reached your threshold or a tool never ran.
On merge, cicd can also build and check a container image or directory.
Your pipeline decides when to approve, publish and deploy that build.

**New here?** [Try the sample app](docs/tutorials/getting-started.md).
Run one check, make it fail on purpose, then see what the full pipeline
catches that the tests missed. You can do all three without editing CI.

## How do I get started?

| What do you need? | Start here |
|---|---|
| **One check** in an existing job | Call a single **module**. [Run lint and tests](#run-your-first-check) or [pick another module](docs/how-to-guides/use-individual-modules.md). |
| **A ready-made pipeline** | A **composite** connects modules and produces one report. Use [`precommit` for pull requests](docs/how-to-guides/use-complete-pipeline.md#run-the-complete-pre-commit-pipeline-locally) and [`commit` on your main branch](#choose-the-commit-pipeline). |
| **A CI workflow** to run those composites | Copy a starter for [GitHub Actions](docs/how-to-guides/use-complete-pipeline.md#github-actions) or [Azure DevOps](docs/how-to-guides/use-complete-pipeline.md#azure-devops). You can also [check before pushing](docs/how-to-guides/run-pipeline-locally.md). |
| **Your own sequence** of checks | [Combine selected modules](docs/how-to-guides/mix-and-match-modules.md) or [build a Dagger pipeline](docs/how-to-guides/build-your-own-pipeline.md). |

Already have CI? [Compare one check](docs/how-to-guides/adopt-incrementally.md)
on the same commit before replacing a step. [Read the verdict](docs/tutorials/getting-started.md#read-a-verdict)
to see which checks ran and what they covered.

### Run your first check

Run this from the root of a **trusted Go, Node.js, Python or .NET project**.
You need Git, Docker running, the [Dagger CLI](https://docs.dagger.io/install)
(CI uses 0.20.8) and [jq](https://jqlang.org/). Replace the example URL
with a credential-free URL for your project.

Dagger fetches the `quality` module at the pinned version. `--src .` tells it
to lint and test the current directory. The report goes into a temporary
directory so the next run won't scan it.

```bash
audit=$(mktemp -d) &&
echo "Evidence directory: $audit" &&
dagger -m github.com/context-and-oss/cicd/src/quality@v6.5.3 call check \
  --src . --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url https://example.com/your-repo \
  export --path "$audit/quality.json" &&
jq '{passed, outcome, testsByLanguage, findingsCount, errors, warnings}' "$audit/quality.json" &&
jq -e -s 'length == 1 and (.[0] | .passed == true and (.sources | length) > 0)' "$audit/quality.json" >/dev/null
```

**Look for `passed: true` and test counts for each required language.**
Dagger can export a report even if tests fail or a tool couldn't run.
The last line checks the verdict and requires tool results because v6.5.1
can return a pass on an unrecognized tree. Review warnings and
[check that tests ran](docs/reference/index.md#require-tests-to-run).

**In the [unreleased source](CHANGELOG.md#unreleased)**, native quality fails
on absent language markers or no confirmed tests. The CI starters also
[compare coverage automatically](docs/how-to-guides/use-complete-pipeline.md#coverage-baseline-and-enforcement)
after a successful measured push. Use matching workflow and module releases
before relying on those defaults.

The module chooses tools by looking for these files in your project.

| Language | Detection marker | Lint | Native test runner |
|---|---|---|---|
| Go | `go.mod` | golangci-lint | `go test` |
| Node.js | `package.json` | ESLint | Project-installed Vitest |
| Python | `pyproject.toml` or `requirements.txt` | Pylint | pytest |
| .NET | `*.csproj`, `*.sln` or `*.slnx` | `dotnet format` | `dotnet test` (VSTest or Microsoft.Testing.Platform) |

Detection uses `find -maxdepth 4`. For another runner, such as Jest, supply
[your own test command](docs/how-to-guides/use-without-dockerfile.md#witnessed-tests-and-coverage-quality-test).
To add [source security checks](docs/how-to-guides/use-individual-modules.md#source-security),
review the [default rule terms](THIRD_PARTY_NOTICES.md#default-semgrep-rules--semgrep-rules-license-v10-not-apache-20)
first. On .NET projects this check can run MSBuild logic. A scan of the
current source doesn't cover the full Git history. Keep existing controls
until you've [compared the scope](docs/reference/step-mapping.md).

### Choose the commit pipeline

`precommit` checks the proposed source change. `commit` checks the merged
source again and uses your `artifact` setting to decide what to build.
For example, a library can use the same pull request checks as a web service
and choose `none` on merge. Set this in the [CI starter](docs/how-to-guides/use-complete-pipeline.md)
or pass `--artifact` to [a local run](docs/how-to-guides/use-complete-pipeline.md#run-the-complete-commit-pipeline-locally).

| What you ship | `artifact` | What to provide |
|---|---|---|
| OCI image | `container` (default) | A Dockerfile, optionally a path and platform |
| Zip or directory | `archive` | [Build command and output directory](docs/how-to-guides/use-without-dockerfile.md#the-commit-stage-run---artifact-archive) |
| Source only | `none` | No build inputs. The software bill of materials (SBOM) lists source dependencies. |

[Verify the build before deployment](docs/how-to-guides/build-once.md).
[Application mode for monorepos](docs/reference/commit-monorepo.md) has narrower
scope. The unreleased source adds app inventories and dependency licence
checks for Node and .NET. Keep the repository dependency vulnerability check.

### Availability and source access

Use a published release at the module coordinates below. Public repositories
support anonymous module fetching; private forks or mirrors require authorized
read-only source access. Verify that the referenced release and files exist and
that GitHub Actions sharing/access policy permits any reusable workflows and
installer actions you call. The Renovate preset also needs access to its source.

Package-feed and notification tokens do not grant module-source access. Do not
reuse a writer token or copy credentials into the application repository.

For local use, obtain a source checkout separately, outside the
application tree being scanned, then replace the remote `-m` value with its absolute module path (for example,
`-m "$CICD_SOURCE/src/security"`), keeping `--src .` pointed at your application.
`CICD_SOURCE` is the path to that checkout. Remote dependencies may still require
read access to their own repositories. A local module checkout does not grant
access to remote reusable workflows or actions; verify platform policy separately.

> **On Azure DevOps?** Module-source access and PR-comment access are separate:
> see [Set up Azure DevOps authentication](docs/how-to-guides/set-up-azure-devops-auth.md).

> **Licence note — default SAST rules.** `scan-source` runs Opengrep (the
> LGPL-2.1 fork of the Semgrep engine, downloaded at run time and not
> redistributed) with rules fetched at run time from `semgrep/semgrep-rules`, which are licensed under the
> **Semgrep Rules License v1.0**, not Apache-2.0: internal business use only, no
> redistribution and no offering them to others as a service. Running cicd as a
> hosted service for others, or redistributing the fetched rules, needs a
> suitable rules licence from Semgrep — or pass your own suitably licensed rules
> with `--sast-rulesets ./your-config.yml`. Details:
> [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md#default-semgrep-rules--semgrep-rules-license-v10-not-apache-20).

---

## Documentation

Browse the [documentation home](docs/index.md) or go directly to a section.

| Section | Purpose | Open when… |
|---------|---------|------------|
| [Tutorials](docs/tutorials/index.md) | Learning-oriented | You're new and want to learn by doing |
| [How-to Guides](docs/how-to-guides/index.md) | Task-oriented | You need to get a specific thing done |
| [Reference](docs/reference/index.md) | Information-oriented | You need exact technical facts |
| [Explanation](docs/explanation/index.md) | Understanding-oriented | You want the *why* behind the design |

Highlights worth bookmarking:

- [12-stage CD model](docs/explanation/continuous-delivery/cd-model/overview.md)
- [Migrating from a hand-rolled pipeline](docs/explanation/migrating-to-cicd.md)
- [Pre-commit quality gates](docs/explanation/continuous-delivery/quality-gates/precommit-gates.md)
- [AI risk analysis](docs/explanation/continuous-delivery/security/risk-analysis.md)

---

## Module reference

Pick a task below. Follow the module name for examples or copy its address
after `dagger -m` to [list functions and flags](docs/how-to-guides/use-individual-modules.md#before-you-run-a-module).

### Ready-made pipelines

The [composites](docs/how-to-guides/use-complete-pipeline.md) package the
results into a directory. Read `comment.md` for the summary and
`combined-evidence.json` for the verdict.

| Composite | When to use it | Address |
|---|---|---|
| [precommit](src/composites/precommit/README.md) | Check source before merge with `run` | `github.com/context-and-oss/cicd/src/composites/precommit@v6.5.3` |
| [commit](src/composites/commit/README.md) | Check merged source and [what you ship](docs/decisions/ADR-005-commit-stage-code-and-artifact.md). Choose the build with `--artifact`. | `github.com/context-and-oss/cicd/src/composites/commit@v6.5.3` |
| [dast](src/composites/dast/README.md) | Check a [running application](docs/reference/dast.md) separately. Export the result of `scan` before calling `package`. | `github.com/context-and-oss/cicd/src/composites/dast@v6.5.3` |

### Individual modules

[Run one function](docs/how-to-guides/use-individual-modules.md) in an
existing job. Checks return JSON files. Builds return containers or
directories that you can pass to other functions.

| Module | What it does | Address |
|---|---|---|
| [quality](src/quality/README.md) | Lint, run tests and measure coverage | `github.com/context-and-oss/cicd/src/quality@v6.5.3` |
| [security](src/security/README.md) | Check code, dependencies, secrets, images and running apps | `github.com/context-and-oss/cicd/src/security@v6.5.3` |
| [risk](src/risk/README.md) | Validate policy decisions. AI discovery is a separate, optional step. | `github.com/context-and-oss/cicd/src/risk@v6.5.3` |
| [build](src/build/README.md) | Build images or archives and generate component inventories | `github.com/context-and-oss/cicd/src/build@v6.5.3` |
| [notify](src/notify/README.md) | Format summaries or send notifications to Teams, GitHub or Azure DevOps | `github.com/context-and-oss/cicd/src/notify@v6.5.3` |

### Groups of checks for custom pipelines

The stage modules return lists of evidence files for [your own pipeline](docs/how-to-guides/build-your-own-pipeline.md).
Their numbers come from the [delivery model](docs/explanation/continuous-delivery/cd-model/stages.md).
See the [roadmap](ROADMAP.md) for other stages.

| Stage | What it groups | Address |
|---|---|---|
| [stage-2](src/stage-2/README.md) | Source checks including licence policy and optional change intent | `github.com/context-and-oss/cicd/src/stage-2@v6.5.3` |
| [stage-4](src/stage-4/README.md) | Container build, component inventory and image scan only | `github.com/context-and-oss/cicd/src/stage-4@v6.5.3` |

Cross-cutting helpers [combine evidence](src/cross-cutting/evidence),
[extract reports](src/cross-cutting/report/README.md), [check intent](src/cross-cutting/intent/README.md),
[verify contracts](src/cross-cutting/contract/main.go) and [build a static dashboard](src/cross-cutting/pages/main.go).
The commit workflow does not publish Pages.

---

## Repo layout

```text
src/
  quality/  security/  risk/  build/  notify/   ← domain modules
  stage-2/  stage-4/                             ← stage orchestrators
  composites/{precommit,commit,dast}/            ← pre-wired pipelines
  cross-cutting/{evidence,report,contract,      ← shared helpers
                 intent,pages}/
  internal/{concurrency,detect,evidence,sarif}/ ← shared Go packages (no Dagger)
templates/{github-actions,azure-devops,local}/  ← copy-paste starters
testdata/                                       ← fixture apps the CI smokes run against
  go-app/  node-app/  python-app/               ← one per auto-detected language
  dotnet-app/  dotnet-app-nolock/  dotnet-mtp-app/   ← .NET: VSTest, no lockfile, MTP runner
  app-workspace/                                ← multi-app monorepo
  vuln-app/                                     ← deliberately vulnerable DAST target
  semgrep-github-actions/                       ← workflow fixtures (*.fixture) for the SAST parser
  zizmor-workflows/                             ← workflow fixtures for the zizmor leg
docs/                                           ← Diataxis docs
scripts/                                        ← release + repo-surface tooling
default.json                                    ← the Renovate preset consumers extend
```

`default.json` is the shared [Renovate](https://docs.renovatebot.com/) preset:
`"extends": ["github>context-and-oss/cicd"]` keeps a consumer's cicd pins current
in whichever of the three pin shapes their pipeline uses.

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [scripts guide](scripts/README.md) to work on the repository,
[docs/explanation/doctrine.md](docs/explanation/doctrine.md) for the engineering
doctrine and [CLAUDE.md](CLAUDE.md) for the codebase guide.

---

## Development

Toolchain: Go 1.26.2, Python 3 with PyYAML for the workflow tests,
Node.js 18 or later (the risk proxy's loopback tests, run by `make
test-scripts` and the risk module's unit tests), git, jq, the
Dagger CLI at the version `DAGGER_VERSION` names in `.github/workflows/ci.yml`,
and a running Docker daemon.

```bash
make test           # internal Go tests
make lint           # golangci-lint on src/internal/
make lint-modules   # golangci-lint on every Dagger module, both tag sets (needs Dagger)
make develop-all    # regenerate every module's Dagger SDK
make sync-schema    # propagate src/internal/evidence/schema.go to module copies
make check-surface  # active docs/templates agree with the shipped implementation
make check-pins     # consumer-facing cicd version pins agree on one version
make test-scripts   # unit tests for the repo-surface + release scripts
make install-hooks  # opt into the local pre-push hook in this repo
make check-hooks    # refuse a clone where git would run no pre-push hook
```

`make check-surface` is the defended repository-surface check: every path the
[inventory](scripts/repo-inventory.json) declares active must exist, readers must be able to reach the docs from this page, local
links must resolve, its cicd pins must agree, and every Dagger command it
documents must exist in module source. CI runs it on every push and PR.

---

## License

cicd is licensed under the [Apache License, Version 2.0](LICENSE); see
[NOTICE](NOTICE). Third-party material copied into this tree, and third-party
content cicd fetches at run time under its own terms — notably the default
Semgrep rules and the Opengrep engine — is recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

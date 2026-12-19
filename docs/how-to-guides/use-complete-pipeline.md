# Use the complete pipeline

A **composite** connects checks and produces one report. A **starter** is
the YAML you copy into your repository. It tells CI when to run a composite,
saves the evidence and fails the job if the verdict fails.

Start with [`precommit` locally](#run-the-complete-pre-commit-pipeline-locally)
or on a pull request in [GitHub Actions](#github-actions) or [Azure DevOps](#azure-devops).
Once you've seen a pull request fail and pass, add [`commit`](#run-the-complete-commit-pipeline-locally)
for the main branch. You can use either composite independently.

## Before you copy anything

The [GitHub pull request example](#github-actions) needs only a workflow
file in your project. To copy the full starters instead, keep a separate
[cicd checkout](../../README.md#availability-and-source-access)
at the release you plan to adopt. If you followed the [walkthrough](../tutorials/getting-started.md),
reuse that copy. From the root of your **application repository**, set the
path to that checkout. This example assumes the two repositories are siblings.

```bash
export CICD_SOURCE="$PWD/../cicd"
git -C "$CICD_SOURCE" describe --tags --exact-match
```

Check the tag against the pins in the templates. Use files from that tag,
as the working branch can contain inputs the release doesn't support.
If you already have workflows with the same names, merge the relevant jobs
into them. The copy examples prompt before overwriting a file.

## Choose the entry points

| CI moment | Module | What it runs |
|-----------|--------|--------------|
| Pull requests and branch pushes | `composites/precommit` | Lint, tests, source security, licence and risk policy checks, plus a review summary. No deployable is built. |
| Main branch commits | `composites/commit` | Check the merged source again, then build and check what you ship according to the setting below. |

| What you ship | GitHub input | Azure variable | Local arguments |
|---|---|---|---|
| An image built from a Dockerfile | `artifact: container` | `ARTIFACT: "container"` | `--artifact container` |
| A directory, for example a web build in `dist` | `artifact: archive` | `ARTIFACT: "archive"` | `--artifact archive --build-cmd "npm ci && npm run build" --output-path dist` |
| Source only | `artifact: none` | `ARTIFACT: "none"` | `--artifact none` |

The default is `container`. For `archive`, set `build-cmd` and `output-path`
on GitHub or `BUILD_CMD` and `OUTPUT_PATH` in Azure to match your build.
For `none`, expect source evidence only. Running-app [DAST](../reference/dast.md)
has its own schedule and runs separately from both composites.

See [archive/none shapes](use-without-dockerfile.md) for non-container repositories.
[Application mode](../reference/commit-monorepo.md) uses explicit
app boundaries and check legs. The working source inventories Node and .NET
dependencies and checks licence declarations. Keep the repository dependency
vulnerability check and review any unmeasured app scope.

Both pipelines run Opengrep (the SAST engine) with default rules fetched at run time from
`semgrep/semgrep-rules`, which are under the **Semgrep Rules License v1.0**,
not Apache-2.0 — internal business use only, no redistribution, no offering
them as a service. If that does not fit your use, pass your own suitably
licensed rules with the `sast-rulesets` input (`./your-config.yml`); see
[THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md#default-semgrep-rules--semgrep-rules-license-v10-not-apache-20).

## GitHub Actions

### Try one pull request

Review the [default scanning rule terms](#choose-the-entry-points).
For a project with public dependencies, save this as
`.github/workflows/precommit.yml` in your application and open a pull
request. The reusable workflow installs Dagger on the runner. You can
[check the result](#verify-the-handoff) without setting up a local copy
of cicd or supplying feed or notification secrets.

```yaml
name: Pre-commit
on:
  pull_request:

permissions:
  contents: read
  security-events: write
  pull-requests: write
  actions: read

jobs:
  precommit:
    uses: context-and-oss/cicd/.github/workflows/precommit.yml@v6.5.3
```

### Set up branch and main builds

From your [separate checkout](#before-you-copy-anything), copy the
[precommit](../../templates/github-actions/precommit.yml) and
[commit](../../templates/github-actions/commit.yml) starters. The full
precommit starter adds branch pushes and cancels superseded pull request
runs. Use it in place of the pull-request-only example above.

```bash
mkdir -p .github/workflows
cp -i "${CICD_SOURCE:?}/templates/github-actions/precommit.yml" .github/workflows/precommit.yml
cp -i "${CICD_SOURCE:?}/templates/github-actions/commit.yml" .github/workflows/commit.yml
```

Check both starters' branch filters if your default branch differs from `main`.
Remove unused secret mappings, including the `secrets:` key if none remain.
Keep the caller permissions from the templates. The workflows use GitHub-hosted
Ubuntu runners and remove preinstalled toolchains to make space. Keep the
default `runs-on` unless you have a compatible hosted runner.

Set the [artifact inputs](#choose-the-entry-points) under `jobs.commit.with`.
The [build handoff guide](build-once.md) explains how to retrieve the result.

Verify that the referenced release exists and platform policy permits these
reusable workflows and actions. Public modules support anonymous fetching;
private copies require read-only source access. See
[availability and source access](../../README.md#availability-and-source-access)
for separate source-checkout/local-module use. Package-feed and notification
credentials do not grant module-source access.

Optional secrets (omit them unless needed):

| Secret | Purpose |
|--------|---------|
| `TEAMS_WEBHOOK` | Posts Teams notifications |
| `NPM_FEED_TOKEN` | Authenticates private npm feeds |
| `NUGET_FEED_TOKEN` | Authenticates private NuGet feeds |

For a **source-only** main branch, this is a complete commit caller without
optional credentials. Use it in place of the copied commit file.

```yaml
name: Commit
on:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write
  actions: read

jobs:
  commit:
    uses: context-and-oss/cicd/.github/workflows/commit.yml@v6.5.3
    with:
      artifact: none
```

### Why the secrets are mapped by name

`secrets: inherit` would hand the reusable workflow every secret the caller
can see. When a feature needs a secret, map **only the keys it needs**; only keys
the reusable workflow declares can be listed. To enable Teams, add this block inside `jobs.commit`, alongside `with`.

```yaml
secrets:
  TEAMS_WEBHOOK: ${{ secrets.TEAMS_WEBHOOK }}
```

An omitted webhook leaves the Teams channel inactive.

### Coverage baseline and enforcement

These defaults require a [release containing the changes](../../CHANGELOG.md#unreleased).
The v6.5.1 release uses the earlier defaults. When upgrading, also update
copied callers, triggers, permissions and Azure templates.

1. **Run on the default branch.** The new precommit starter runs on branch
   pushes as well as pull requests. This adds a precommit run alongside commit
   on the default branch. Each workflow needs its own successful measured run.
   On GitHub keep `actions: read`. On Azure set `COVERAGE_BRANCH` to your full
   ref, and grant the build identity read access to builds and their artifacts.
2. **Check the first measurement.** Open `combined-evidence.json`. Look for
   percentages in `coverageByLanguage` and `skipped:no-baseline`. Native runners
   report coverage where available. For your own commands, supply a
   [supported report](use-without-dockerfile.md#the-coverage-ratchet) via
   `coverage-path` or the leg's `coveragePath`. A run with no measurement
   cannot seed a comparison.
3. **Prove the gate.** In a test branch, lower coverage by more than one
   percentage point. Check `coverageBaselineByLanguage`, `coverageRatchet`
   and the job result. Expect `fail` and a failed job. A previously measured
   language disappearing also fails. Restore the tests and rerun.

The default mode is `gate` and tolerance is `1.0` percentage point. Use
`coverage-gate` and `coverage-tolerance` on GitHub, or `COVERAGE_GATE` and
`COVERAGE_TOLERANCE` in Azure. For an advisory comparison select `warn`.
An empty mode disables retrieval. See the [lookup rules](../reference/index.md#evidence-envelope-fields-coverageratchet)
for retention, caller identity and first-run behaviour.

Retain minimum-coverage, blocking licence, full-history secrets and live-verification
protections until equivalent scope and enforcement are configured and verified.
A relative ratchet is not a minimum; default licence warn mode is not blocking.

## Azure DevOps

For one application, [copy the starters](#copy-the-starter-pipelines).
For several projects, [share templates from GitHub](#use-shared-templates-from-github)
through a service connection.

### Copy the starter pipelines

Set [`CICD_SOURCE`](#before-you-copy-anything) and copy the
[precommit](../../templates/azure-devops/precommit.yml) and
[commit](../../templates/azure-devops/commit.yml) starters.

```bash
mkdir -p .pipelines
cp -i "${CICD_SOURCE:?}/templates/azure-devops/precommit.yml" .pipelines/precommit.yml
cp -i "${CICD_SOURCE:?}/templates/azure-devops/commit.yml" .pipelines/commit.yml
```

Create a pipeline for **each** YAML file. Adjust the branch filters and set
`ARTIFACT` in the commit template. The same three shapes apply here, with
`BUILD_CMD` and `OUTPUT_PATH` for archives. Configure the optional features
described at the top of each template as needed.

| Variable | Required for | Purpose |
|----------|--------------|---------|
| `ADO_ORG` | precommit PR comments | Azure DevOps organization name |

For **Azure Repos**, an owner must configure a required target-branch
**Build validation** policy selecting the precommit pipeline. YAML `pr:` does not
establish Azure Repos PR validation. Verify an actual PR-triggered run, the required
policy's blocking behavior, and comment delivery separately. For GitHub-hosted
source in Azure Pipelines, YAML PR triggers apply subject to platform settings.

For comments, expose `System.AccessToken` and grant the build service permission
to contribute to pull requests; see [authentication](set-up-azure-devops-auth.md).

### Use shared templates from GitHub

If Azure DevOps should use centrally managed templates from GitHub, create a
GitHub service connection in the Azure DevOps project:

1. Open **Project settings**.
2. Open **Pipelines > Service connections**.
3. Create a **GitHub** service connection.
4. Authorize the GitHub organization or repository that stores the shared
   pipeline templates.
5. Name the connection consistently, for example `github-shared-pipelines`.

Then keep only a small pipeline file in each application repository. The
application repository owns triggers; the shared template owns jobs, steps, and
pipeline behavior.

```yaml
trigger:
  branches:
    include:
      - '*'

pr:
  branches:
    include:
      - '*'

resources:
  repositories:
    - repository: cicdTemplates
      type: github
      name: context-and-oss/cicd
      endpoint: github-shared-pipelines
      ref: refs/tags/v6.5.3

extends:
  template: templates/azure-devops/shared/precommit.yml@cicdTemplates
```

For the commit pipeline, use the same service connection and point at the commit
template:

```yaml
trigger:
  branches:
    include:
      - main

resources:
  repositories:
    - repository: cicdTemplates
      type: github
      name: context-and-oss/cicd
      endpoint: github-shared-pipelines
      ref: refs/tags/v6.5.3

extends:
  template: templates/azure-devops/shared/commit.yml@cicdTemplates
```

Keep template refs pinned to a released tag. Move projects to a newer tag
deliberately instead of tracking `main`.

The GitHub service connection authorizes fetching the YAML template repository.
It does not automatically authorize Dagger's separate module fetch inside the run.
Establish separately authorized read-only module-source access, or use local module
paths from an authorized separate checkout; never substitute a writer credential.
Verify the pinned shared-template files and their module dependencies before use.

When the service connection is not granted to all pipelines, the first run may
pause and ask an Azure DevOps admin to permit that pipeline to use the
connection.

## Verify the handoff

1. Open a test PR. Confirm the precommit job ran for the intended revision.
   In the run's artifacts, download `precommit-evidence-<commit>`. Open
   `comment.md` for the summary, then check the [combined verdict and scope](../tutorials/getting-started.md#read-a-verdict)
   in `combined-evidence.json`. GitHub PR comments are limited to same-repository PRs.
2. Introduce a failing test in that PR. Confirm that the test row fails, the
   job turns red, and evidence remains downloadable. Verify your target branch
   actually blocks the merge. Fix the test and confirm the next run passes.
3. If you added the commit job, look for `commit-evidence-<commit>` on the
   separate run after merge. For `container` or `archive`,
   [verify the candidate](build-once.md#deploy-the-exact-assessed-bytes) from
   that run. For `none`, expect no deployable.
4. Keep existing controls until the [scope and enforcement](../reference/step-mapping.md)
   match. To roll back, restore the previous required job and confirm it runs
   before removing its replacement.

## Run the complete pre-commit pipeline locally

To [try the sample](../tutorials/getting-started.md#3-run-the-pull-request-composite),
use the walkthrough. For your own project, run the following from the root of
a trusted Git checkout with Docker running, [Dagger](https://docs.dagger.io/install)
and [jq](https://jqlang.org/) installed. Replace the example URL with a
credential-free repository URL. Review the [rule terms](#choose-the-entry-points)
first. These prerequisites apply to both local examples.

```bash
audit=$(mktemp -d) &&
echo "Evidence directory: $audit" &&
dagger -m github.com/context-and-oss/cicd/src/composites/precommit@v6.5.3 call run \
  --src . \
  --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path "$audit" &&
cat "$audit/comment.md" &&
jq -e -s 'length == 1 and (.[0] | .passed == true)' "$audit/combined-evidence.json" > /dev/null
```

The final command checks the verdict even if Dagger exported successfully.
Inspect the [tool results and test counts](../tutorials/getting-started.md#read-a-verdict)
before relying on a pass. For a run that also computes the change diff,
use the [local pre-push script](run-pipeline-locally.md).

## Run the complete commit pipeline locally

With the [same prerequisites](#run-the-complete-pre-commit-pipeline-locally),
run this from an application with a Dockerfile. For other projects replace
`--artifact container` with the [local arguments for your build](#choose-the-entry-points).
You own publishing and deployment.

```bash
audit=$(mktemp -d) &&
echo "Evidence directory: $audit" &&
dagger -m github.com/context-and-oss/cicd/src/composites/commit@v6.5.3 call run \
  --src . \
  --artifact container \
  --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path "$audit" &&
cat "$audit/comment.md" &&
jq -e -s 'length == 1 and (.[0] | .passed == true)' "$audit/combined-evidence.json" > /dev/null
```

The defaults are `Dockerfile` at the source root and `linux/amd64`.
Override them with `--dockerfile` and `--platform` locally, `dockerfile` and
`platform` in GitHub Actions or `DOCKERFILE` and `PLATFORM` in Azure DevOps.

### Read the exported reports

Start with `comment.md` for either composite. Use the other files when you
need to investigate a failure or pass the result to another job.

| File | Meaning |
|------|---------|
| `combined-evidence.json` | Combined pass/fail state and finding counts |
| `findings.sarif` | SARIF findings suitable for code scanning |
| `sbom.cdx.json` | CycloneDX SBOM when a module produced one |
| `comment.md` | Markdown summary for CI job summaries or PR comments |
| `concerns/index.json` | [Results by concern](../reference/findings-by-concern.md) and unanswered questions |
| `parts/index.json` | Index of the original evidence files |
| `artifacts/` | Retained build when produced. CI uploads the passing candidate separately. |

## Tune the gate

Use `--fail-on` to decide which severities fail the pipeline:

| Value | Behavior |
|-------|----------|
| `CRITICAL` | Fail only on critical findings |
| `HIGH` | Fail on high or critical findings |
| `MEDIUM` | Fail on medium, high, or critical findings |
| `LOW` | Fail on any finding |
| `NONE` | Never fail on findings; useful for first rollout |

`NONE` suppresses **findings**, not non-runs: a step that could not execute still
reports `passed: false` at every threshold, with the reason in `errors[]`. A green
`NONE` run therefore does not mean clean or complete examination. Inspect warnings,
suppressions and per-source scope, examined and rules metadata even when `passed`
is true; partial or unrequested checks may not fail the verdict.

## Related

- [Run the pipeline locally](run-pipeline-locally.md)
- [Mix and match modules](mix-and-match-modules.md)
- [Use individual modules](use-individual-modules.md)

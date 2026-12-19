# Use individual modules

Keep your existing CI job and add one function where you need it. For
example, if your pipeline already builds the application, you can run
its tests with `quality` or check the image you already built with `security`.

| I want to… | Call | Result |
|---|---|---|
| Lint and test my project | [`quality check`](#quality) or [`quality test` with my own command](use-without-dockerfile.md#witnessed-tests-and-coverage-quality-test) | JSON with the verdict and available test counts |
| Check code and dependencies | [`security scan-source`](#source-security) | JSON with findings and tool results |
| Check an existing image | [`security scan-image`](#image-security) | JSON for that image |
| Enforce reviewed decisions | [`risk validate`](#risk) | Policy result without an AI call |
| Build an image or list its components | [`build build` or `build sbom`](#build-and-sbom) | A container or a JSON report, respectively |
| Preview a pull request summary | [`notify github-build-comment`](#notifications) | Markdown you can read locally |

Want the checks bundled with one verdict? [Use a composite](use-complete-pipeline.md).

## Before you run a module

Run the shell examples from a **trusted application checkout** with Git,
Docker running, [Dagger](https://docs.dagger.io/install) and [jq](https://jqlang.org/).
Replace the example repository URL with a credential-free URL. The
`-m` address selects the released module. The `--src` or `--source`
argument points to the code you want it to read.

Use `functions` to see what the module offers and `--help` to see the
arguments for one function. These commands load the module without running
your tests. Substitute any address from the [module directory](../../README.md#module-reference)
in the first command to explore a different module.

```bash
dagger -m github.com/context-and-oss/cicd/src/quality@v6.5.3 functions
dagger -m github.com/context-and-oss/cicd/src/quality@v6.5.3 call check --help
```

Public modules allow anonymous access. For a private copy, set up
[read-only source access](../../README.md#availability-and-source-access)
or point `-m` to a separate local checkout.

The [Go example](#quality) shows a complete gate. The other local examples
show how to inspect a result. For CI, follow the [GitHub Actions](#github-actions-example)
or [Azure DevOps](#azure-devops-example) example. Always export to a fresh
path, stop if export fails and [read the verdict](../tutorials/getting-started.md#read-a-verdict)
of every required check. Keep reports outside the source tree when running
several checks so later steps don't scan earlier output.

## Quality

For Go, require a passing verdict **and** at least one passing test.
For automatic language detection, use the [multi-language example](../../README.md#run-your-first-check).

```bash
audit=$(mktemp -d) &&
echo "Evidence directory: $audit" &&
dagger -m github.com/context-and-oss/cicd/src/quality@v6.5.3 call check \
  --src . --include go --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url https://example.com/your-repo \
  export --path "$audit/go.json" &&
jq '{passed, testsByLanguage, errors, warnings}' "$audit/go.json" &&
jq -e -s 'length == 1 and (.[0] |
  .passed == true and
  (.testsByLanguage.go.passed | type == "number" and . > 0) and
  .testsByLanguage.go.failed == 0
)' "$audit/go.json" >/dev/null
```

The last line fails if the test counts are missing or every test skipped.
Repeat `--include` to select languages (`go`, `node`, `python`, `dotnet`).
This selects quality tools and leaves other scans unchanged. To require
tests for another language, change `--include go` and both `.go` keys in the
filter to match the language, for example `--include node` and `.node`. For multiple
languages, require the count checks for each one. Keep any existing
checks for specific test suites or coverage thresholds.

## Source security

This check looks for problems in the code, exposed secrets and vulnerable
dependencies. Review the [default scanning rule terms](../../THIRD_PARTY_NOTICES.md#default-semgrep-rules--semgrep-rules-license-v10-not-apache-20)
first. On .NET projects, check [what runs during the scan](../../src/security/README.md).

```bash
dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-source \
  --src . \
  --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path ./evidence-security.json
```

Scope a scan when a repository has generated or vendored content:

```bash
dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-source \
  --src . \
  --path services/api \
  --exclude vendor \
  --exclude generated \
  --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path ./evidence-security.json
```

## Image security

Scan a built container image:

```bash
dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-image \
  --image alpine:3.19 \
  --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path ./evidence-image-security.json
```

## Web security

Run a passive OWASP ZAP baseline scan against a live target:

```bash
dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-web \
  --target https://staging.example.com \
  --mode baseline \
  --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path ./evidence-web-security.json
```

Use `--mode full` only against environments you own and are authorized to attack.

## Risk

Validate committed `findings.json` and `decisions.json` in CI:

```bash
dagger -m github.com/context-and-oss/cicd/src/risk@v6.5.3 call validate \
  --source . \
  --fail-on HIGH \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path ./evidence-risk.json
```

AI discovery is opt-in and requires configured LLM access (native
`ANTHROPIC_API_KEY` or an explicitly configured proxy). It sends selected source
files in full up to the prompt budget; `scan-manifest.json` records the selection.
Review [authentication and data scope](run-pipeline-locally.md#ai-risk-scan-risk-module-only)
and [what reaches the model](../../src/risk/README.md#what-the-scan-sends-to-the-model)
before running it. Policy-only `validate` does not perform AI discovery.

Generate those files during an authorized local review:

```bash
dagger -m github.com/context-and-oss/cicd/src/risk@v6.5.3 call scan \
  --source . \
  export --path .
```

Then review `decisions.json`, commit both risk files, and let `validate` enforce
the decisions in CI.

## Build and SBOM

Build an OCI image (this command alone does not retain an SBOM):

```bash
dagger -m github.com/context-and-oss/cicd/src/build@v6.5.3 call build \
  --src . \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo"
```

The following is a **separate standalone inventory of Alpine**, not of the
application image above:

```bash
dagger -m github.com/context-and-oss/cicd/src/build@v6.5.3 call sbom \
  --image alpine:3.19 \
  --commit-sha "$(git rev-parse HEAD)" \
  --branch "$(git branch --show-current)" \
  --repo-url "https://github.com/your-org/your-repo" \
  export --path ./evidence-sbom.json
```

Use a custom Dockerfile path or platform with `--dockerfile` and `--platform`
when calling `build`. For application-image evidence, pass the actual returned
`Container` from `Build` into `Sbom` and `ScanImage` in your Dagger module, or
use the [commit composite](use-complete-pipeline.md), which connects them.

## Notifications

Build a PR or build-summary comment from an evidence file:

```bash
dagger -m github.com/context-and-oss/cicd/src/notify@v6.5.3 call github-build-comment \
  --summary ./evidence-security.json \
  --pipeline-name security \
  export --path ./comment.md
```

Post to Teams when you have an incoming webhook. `teams` returns an evidence
envelope of its own, so export it — that document is the only place that says
whether the card arrived:

```bash
dagger -m github.com/context-and-oss/cicd/src/notify@v6.5.3 call teams \
  --summary ./evidence-security.json \
  --pipeline-name security \
  --webhook-url env:TEAMS_WEBHOOK \
  export --path ./evidence-teams.json
```

Its `outcome` is `CLEAN` when the card was delivered, `SKIPPED` when
`TEAMS_WEBHOOK` held nothing to post to, and `ERROR` when the card was
attempted and lost — a rotated or revoked webhook looks exactly like the last
case. `passed` stays `true` in all three: a notification is not a gate. Pass
`--webhook-url` only when the value exists; the composites' starter workflows
guard it for the same reason.

## GitHub Actions example

This job runs only the source security module and uploads its evidence:

```yaml
name: Source security

on:
  pull_request:

permissions:
  contents: read

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Dagger
        # Checksum-verified download, no `curl install.sh | sh`.
        uses: context-and-oss/cicd/.github/actions/install-dagger@v6.5.3
        with:
          version: 0.20.8

      - name: Run source security scan
        run: |
          set -euo pipefail
          rm -f ./evidence-security.json
          dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-source \
            --src . \
            --fail-on HIGH \
            --commit-sha "$GITHUB_SHA" \
            --branch "$GITHUB_REF_NAME" \
            --repo-url "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
            export --path ./evidence-security.json

      - name: Gate on the verdict
        # dagger call exits 0 whatever the verdict; it is in the file. A
        # missing file or a missing `passed` fails here too.
        run: jq -e -s 'length == 1 and .[0].passed == true' ./evidence-security.json > /dev/null

      - name: Upload evidence
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-evidence-${{ github.sha }}
          path: ./evidence-security.json
```

When substituting another **evidence-producing check**, update the export
and verdict paths together. A build may return a container or directory, and
a notification preview returns a rendered document. Only grade `passed` on
an evidence envelope. See [return types](../tutorials/getting-started.md#how-the-pieces-fit).

To upload SARIF to GitHub code scanning, wrap one or more evidence files with
`cross-cutting/evidence` first and upload the generated `findings.sarif`.

## Azure DevOps example

This pipeline runs the same source security module:

```yaml
trigger: none

pr:
  branches:
    include:
      - '*'

pool:
  vmImage: ubuntu-latest

variables:
  DAGGER_VERSION: "0.20.8"

steps:
  - checkout: self
    fetchDepth: 0

  # Install Dagger: copy the "Install Dagger CLI" step from
  # templates/azure-devops/commit.yml. It verifies the download against its
  # checksum and needs no sudo, where piping install.sh into sh runs a script
  # nobody read.

  - bash: |
      set -euo pipefail
      mkdir -p ./out
      rm -f ./out/evidence-security.json
      dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-source \
        --src . \
        --fail-on HIGH \
        --commit-sha "$(Build.SourceVersion)" \
        --branch "$BUILD_SOURCEBRANCHNAME" \
        --repo-url "$(Build.Repository.Uri)" \
        export --path ./out/evidence-security.json
    displayName: Run source security scan

  - bash: jq -e -s 'length == 1 and .[0].passed == true' ./out/evidence-security.json > /dev/null
    displayName: Gate on the verdict

  - publish: ./out/evidence-security.json
    artifact: security-evidence-$(Build.SourceVersion)
    displayName: Upload evidence
    condition: always()
```

For Azure Repos, an owner must configure target-branch **Build validation** for
this pipeline; YAML `pr:` alone does not establish PR validation. Verify a real PR
run and required policy. For GitHub-hosted source, YAML PR triggers apply subject
to platform access settings. Module-source authorization remains separate from
feed and PR-comment credentials.

## Related

- [Use the complete pipeline](use-complete-pipeline.md)
- [Build your own pipeline](build-your-own-pipeline.md)
- [Mix and match modules](mix-and-match-modules.md)

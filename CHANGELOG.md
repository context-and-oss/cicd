# Changelog

See [GitHub Releases](https://github.com/context-and-oss/cicd/releases) for
the release notes for each tag. This page highlights changes that affect
adoption, upgrades and evidence readers.

## v7.0.0

### Upgrading from v6

Update both the workflow and module pins. Merge the changes into any copied
GitHub callers, Azure templates and local runners. A version bump alone
leaves copied triggers and permissions unchanged.

- If a docs-only repository used a passing quality run with no detected
  project, select the checks that apply to its files instead.
- Allow each workflow to read previous builds and artifacts. Seed its
  coverage baseline with a successful measured default-branch run. Then
  [verify the gate](docs/how-to-guides/use-complete-pipeline.md#coverage-baseline-and-enforcement)
  by lowering coverage by more than one percentage point.
- Keep any absolute coverage minimum and repository-wide dependency checks.

### Changes

- [Precommit preparation](docs/how-to-guides/build-once.md#configure-shared-preparation)
  now shares a Node or .NET workspace with lint and one selected test.
  Both GitHub Actions and Azure Pipelines accept the preparation inputs.
- Evidence schema 1.12.0 adds optional `sources[].durationMs`. The summary
  shows per-tool timings when available and explains missing reports.
  A missing verdict still blocks the job.

- **Breaking gate changes.** Native quality fails on no supported language,
  missing test counts or zero executed tests. Caller-supplied commands fail
  when recognized counts prove no tests ran. Empty and entirely skipped
  evidence bundles fail. Compose only relevant checks for docs-only trees.
- The [coverage gate](docs/how-to-guides/use-complete-pipeline.md#coverage-baseline-and-enforcement)
  defaults to a one-point tolerance on GitHub and Azure, including native
  tests. Lost measurements and invalid supplied baselines block gated runs.
  Precommit adds a default-branch run alongside commit to seed its own history.
  Review CI usage, artifact permissions, branch names and existing thresholds.
- [Application mode](docs/reference/commit-monorepo.md) resolves Node and
  .NET packages, emits a scoped CycloneDX SBOM and checks dependency licences.
  Include project manifests and supported lockfiles in the checkout. Inventory
  errors fail the run. Application vulnerability assessment remains skipped.
- The licence check on a supplied SBOM now uses only supported SBOM flags.

- The GitHub commit and precommit workflows and the Azure DevOps starters
  export into new directories outside the checkout. The gate requires one
  JSON object with a boolean `passed`. The GitHub DAST report applies
  the same verdict check. These GitHub workflows return an empty
  `evidence-artifact` when the upload produced no artifact. Keep checking
  the job result before publishing.
- The local runner clears its previous verdict and rejects malformed verdicts
  even in advisory mode. The repository and the copyable starter now run
  the same script.
- [Getting started](docs/tutorials/getting-started.md) demonstrates a passing
  check and a deliberate coverage failure. The [setup guide](docs/how-to-guides/use-complete-pipeline.md)
  includes a rollout check for each platform.

## v6.1.0 through v6.5.0

| Release | What changed for evidence readers |
|---|---|
| v6.5.0 | Findings can carry a `category` and `classificationSource`. Treat an absent category as unclassified. |
| v6.4.0 | Tool rows disclose attributed errors, warnings and omissions. Check suppressed and accepted counts before interpreting zero findings. |
| v6.3.0 | CI uploads a separate [findings-by-concern artifact](docs/reference/findings-by-concern.md). |
| v6.2.0 | Each concern file lists its own findings, with a separate cap and listing counts. |
| v6.1.0 | Evidence can identify the producing run and distinguish a PR head from the scanned commit. Intent has its own concern. |

## Upgrading from v5 to v6

**v6.0.0 changes the source gate.** Update filters that look for the
`semgrep` tool name or message prefix to match `opengrep`. Review new
results before enforcing the upgrade. The source check also runs Roslyn
analyzers for supported .NET projects, executing MSBuild logic, and zizmor
for GitHub workflows. Read the [security module upgrade notes](src/security/README.md)
for coverage limits, partial results and the separate advisory taint check.

**v6.0.1 removes Pages publishing from the commit workflow.** The
`deploy-pages` input is deprecated and ignored. Keep report publication in
your own workflow using the [evidence handoff](docs/decisions/ADR-006-the-consumer-publishes-release-reports.md).

## v5.1.4 through v5.1.8

These patches corrected adoption examples and source-access guidance, updated
scanner execution and partial-result reporting, and repaired private npm feed
authentication in the quality module.

## v5.1.3

The initial source release included the Stage 2 source gate, the commit
composite's `container`, `archive` and `none` paths, and independent running-app
DAST. See the [module map](README.md#module-reference) for current entry points.

## Source preparation history

The initial source proposal used coherent `v5.1.2` pins before the separately
approved bootstrap. That proposal was not a matching destination release.
The preparation work:

- Generalised private operational narratives and replaced captured diagnostics
  with invented ordering/classifier fixtures while retaining regression cases.
- Described release checks without private organisation-specific names;
  retained runtime endpoints, guards and policy checks.
- Distinguished auto-merge arming, bypass permission and required human approval;
  permission to bypass is not an approving review.
- Retained Trivy attribution and added ZAP excerpt provenance/source notices.
  Default Semgrep rules remain under restrictive runtime terms. The workflow
  compatibility adapter obtains upstream content at runtime and retains its
  notices rather than distributing an upstream rule body in this tree.
- Retained allocation hardening and regression tests. Local validation alone
  did not establish destination release behaviour.
- Updated the SARIF upload action to its verified pinned revision without
  changing workflow permissions or findings thresholds.

# Publish the findings by concern, and say where they are

## Goal

Starting from a pull request, a commit or a run id, a reader, or an agent, must
be able to get one concern's findings in a few small steps. The files already
existed: every run writes `concerns/index.json` and one file per concern with
that concern's findings, the commit and the run. But they reached a reader only
inside the full evidence archive, one zip of several megabytes, and the archive
name embedded the scanned commit, which on a pull request run is a merge commit
nobody can derive from the pull request. Nothing in the pull request comment
named the archive either. The reader had to list the run's artifacts, guess,
and download everything to read one small file.

This is the last of the changes that make the findings of a run findable. Typed
omission counts are a separate, later change.

## Change locations and reason

- `.github/workflows/precommit.yml`, `commit.yml`, `commit-monorepo.yml`,
  `dast.yml` — upload `concerns/` as an artifact of its own (`precommit-concerns`,
  `commit-concerns`, `commit-concerns-<app-id>`, `dast-concerns-<mode>`) and
  declare it as the `concerns-artifact` output. The name carries no commit,
  because the run is what a reader can reach: the report links it. The files are
  staged under a `concerns/` directory first, because uploading the directory
  itself would put its files at the artifact root and break the paths
  `index.json` names. `overwrite` lets a re-run attempt replace the attempt
  before it under the same name; every file names its attempt. The output is
  empty when nothing was uploaded, because a name for an artifact that does not
  exist reads exactly like one that does.
- The same workflows, apart from the application workflow, which renders no
  report — append one line to `comment.md` naming the artifact, with the
  download command, before the job summary and the pull request comment are
  published. It is written only when the upload produced an artifact. The
  values reach the shell through the step's `env:`.
- `.github/workflows/dogfood-precommit.yml` — the same, as
  `precommit-dogfood-concerns`, so this repository's own pull requests show it.
- `templates/azure-devops/` (all five) — publish the staged `concerns/` as
  `<pipeline>-concerns-<job attempt>`, because a retried job cannot publish under
  a name the run already holds, and name it in the build summary. The pull
  request comment on Azure DevOps is rendered by `notify` from the combined
  evidence and keeps its run link; it does not name the artifact.
- `templates/github-actions/` — the starters list the new output. The
  precommit starter's three commented `runs-on`, `parallelism` and
  `node-project-limit` lines, which sat inside the comment showing how to
  download the evidence artifact, move back into the commented `with:` block
  they document.
- `docs/reference/findings-by-concern.md` (new), `docs/reference/index.md`,
  `dast.md`, `commit-monorepo.md` — the artifact, the fields, how to read a zero,
  and the commands from a pull request to one concern's findings.
- `docs/decisions/ADR-006-the-consumer-publishes-release-reports.md` — an
  amendment making the `concerns/` files, the artifact names and the output part
  of the contract.

## Bounded change

- The full evidence artifact keeps its name and contents; it still contains
  `concerns/`. No module, envelope, verdict or gate changes.
- `concerns/` is small by construction: one file per concern, each capped at
  1,000 findings.
- cicd still publishes nothing outside the CI system's own artifacts.

## Invariants

- The report names the artifact only after an upload that produced one.
- The `concerns-artifact` output is empty when nothing was uploaded.
- The downloaded paths match the `file` entries in `concerns/index.json`.

## Evidence and checks

- `make check-surface` (the output chain, guarded flags and step size),
  `make check-ado-templates`, `scripts/check-workflow-pins.py`.
- This pull request's own dogfood run: the comment carries the line, and the
  `precommit-dogfood-concerns` artifact downloads with `concerns/index.json` and
  the concern files at the paths the index names.

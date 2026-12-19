# Reference

Information-oriented technical facts. For task-oriented recipes see
[How-to Guides](../how-to-guides/index.md).

## Adoption

- [Step mapping: existing CI → cicd](./step-mapping.md) — the canonical
  "I run X today, what is it in cicd?" lookup, with a replace / feed-in / keep
  verdict per step.

## Evidence

- [Findings by concern](./findings-by-concern.md) — the `concerns/` files and
  the artifact that carries them, what each field says, how to read a zero, and
  the commands from a pull request to one concern's findings.

### Read a verdict

Start with `combined-evidence.json` in a composite export or the JSON file
from an individual check. The same field can answer different questions from
the workflow's exit status.

```bash
jq '{passed, outcome, errors, warnings, coverageRatchet,
     checks: [.sources[]? | {tool, passed, outcome, durationMs, examined, omitted}]}' combined-evidence.json
```

| What you see | What to check next |
|---|---|
| No file, invalid JSON or a missing boolean `passed` | Check the export step and stop the job. A previous run's verdict belongs to that run. |
| `passed: false`, zero findings | Read `errors` and the failing source rows. A failed test, a coverage threshold or a tool that couldn't run can all block the job. |
| `passed: true` with findings | Check the severity threshold and any warning-only policies. `NONE` still fails a required check that couldn't run. |
| `SKIPPED`, missing outcome, or a zero count | Inspect `warnings`, `examined.partial`, `omitted` and `concerns/index.json` → `notAnswered`. An absent outcome means the producer supplied no outcome. |
| Coverage never blocks | Check `coverageByLanguage`, `coverageBaselineByLanguage` and `coverageRatchet`. [Seed the baseline](../how-to-guides/use-complete-pipeline.md#coverage-baseline-and-enforcement) and test a deliberate drop. |

In the unreleased source the job summary shows a Duration column when
at least one source reports a time. `sources[].durationMs` measures wall
time in milliseconds. Zero means less than a millisecond. An omitted
value appears as “not measured”. A skipped tool may have timed its
applicability check. Operations can overlap or share setup, so adding
the rows does not give the total runtime. Source inventory time covers
assembling the inventory from the dependency result. The dependency
row carries the time spent resolving packages.

The aggregate outcome can be `SKIPPED` when some checks ran and others
skipped. For example, tests can pass without reporting coverage. Check
the required source rows and the per-language counts before accepting a run.

If export produced no Markdown report, the job summary points to the
export step. Missing verdict JSON still fails the gate.

The combined findings list is capped at 1,000. Use `findingsCount` for the
reported total, `concerns/` for the breakdown and `parts/index.json` to locate
individual envelopes. [Extract a native report](../../src/cross-cutting/report/README.md)
from a part that carries it. In custom pipelines, supply every required part to
`evidence wrap` and check for missing inputs before aggregation. In the unreleased
source, an empty or entirely skipped set fails. A successful optional check
cannot tell you whether another required part went missing.

### Require tests to run

The unreleased native check fails if detection finds no supported language,
or a native runner cannot confirm at least one executed test. This also applies
at `--fail-on NONE`. Use the applicable modules individually on docs-only trees.
A caller-supplied command can have a custom output format. Explicit counts
showing only skips or zero tests fail, while an unrecognized format leaves the
command's exit status as the evidence.

For workflows that require Go tests, add this after export. An absent
count, a failing verdict or an entirely skipped suite fails the check.

```bash
jq -e -s 'length == 1 and (.[0] |
  .passed == true and
  (.testsByLanguage.go.passed | type == "number" and . > 0) and
  .testsByLanguage.go.failed == 0
)' combined-evidence.json >/dev/null
```

For the [first check](../../README.md#run-your-first-check), use
`"$audit/quality.json"` as the input file. Adapt the language key to the
counts your runner reports. A single passing test only establishes that
some tests ran. Keep any existing checks for required suites or minimum coverage.

## Supply chain

- [Runtime tool images](./runtime-images.md) — which container images cicd runs,
  why the repository-selected ones are digest-pinned while consumer toolchains
  are not, and how a pin is added, checked and updated.

## Dynamic analysis

- [Running-app DAST](./dast.md) — the three shapes, every parameter at each of
  the three layers (workflow → composite → module), the `dast/1.0` evidence
  payload, and the disclosure lines that say what a green scan did not cover.

## Pipeline harness

- [Application commit evidence](./commit-monorepo.md) — workflow parameters,
  explicit app scope, shared scanners and separate evidence bundles.
- [Workflow `run:` step size ceiling](./workflow-step-size.md) — a step big
  enough makes GitHub refuse the workflow at startup, so it vanishes from the
  check list instead of going red; what we measured, and the budget that guards
  it.

## Source checks and artifact builds

These tables cover common inputs. See the [module map](../../README.md#module-reference)
and the full [precommit](../../.github/workflows/precommit.yml) and
[commit](../../.github/workflows/commit.yml) workflow definitions for the complete interfaces.

### Module functions

| Function | Module | Returns | Parameters |
|----------|--------|---------|------------|
| `build-archive` | `src/build` | `Directory` (the built artifact) | `--src`, `--build-cmd`, `--output-path`, `--toolchain-image` (optional), provenance (`--commit-sha`, `--branch`, `--repo-url`) |
| `test` | `src/quality` | evidence `File` | `--src`, exactly one of `--test-cmd` / `--test-legs` (JSON array of legs: `label`, `language`, `cmd`, optional `coveragePath`, `toolchainImage`), `--coverage-path` (optional, `--test-cmd` only), `--baseline` (optional file: prior evidence envelope or bare `{"coverageByLanguage": {...}}`), `--tolerance` (default `1.0`), `--coverage-gate` (`gate`\|`warn`, default `gate`), `--toolchain-image` (optional), `--include` (optional), provenance |
| `check` (extended) | `src/quality` | evidence `File` | existing params + `--lint-only` (optional bool: skip the test loop) |
| `scan-archive` | `src/security` | evidence `File` | `--src` (source tree → lockfile SBOM + dependency vulns), `--output-dir` (built artifact → secrets scan), `--archive-gitleaks-config` / `--archive-gitleaks-ignore` (gitleaks policy for that scan, read from `--src`), `--fail-on` (default `HIGH`), provenance |
| `run` | `src/composites/commit` | audit `Directory` | `--src`, provenance (`--commit-sha`, `--branch`, `--repo-url`), `--artifact` (`container`\|`archive`\|`none`, default `container`), `--fail-on` (default `HIGH`); source-gate passthrough (`--include`, `--sast-rulesets` default `p/security-audit`, `--diff`, coverage knobs, `--test-cmd`/`--test-legs`/`--coverage-path`, `--baseline`, `--tolerance`, `--coverage-gate`, `--toolchain-image`, npm/nuget feeds); container shape (`--dockerfile` default `Dockerfile`, `--platform` default `linux/amd64`); archive shape (`--build-cmd`, `--output-path`, both required for `--artifact archive`); `--verify-secrets` (default `false`, container only); `--teams-webhook`/`--run-url` (optional); run identity `--run-id`/`--run-attempt`/`--head-sha` (optional, recorded in `combined-evidence.json`'s `run` block; `--head-sha` only on a pull request run where it differs from `--commit-sha`) |
| `run` (extended) | `src/composites/precommit` | audit `Directory` | existing params + the `test`/ratchet params above + `--require-intent` (optional bool, default off — turns on the change-intent gate; `--intent-globs` narrows what counts as an intent artifact) |

### Evidence envelope fields (coverage/ratchet)

| Field | Type | Meaning |
|-------|------|---------|
| `coverageByLanguage` | map lang → pct | measured coverage |
| `coverageBaselineByLanguage` | map lang → pct | baseline the ratchet compared against |
| `coverageRatchet` | string | `pass` \| `fail` \| `skipped:no-baseline` \| `skipped:no-coverage-output` \| `skipped:warn-mode` |

The combined envelope (`combined-evidence.json`) merges all three; ratchet
merge is fail-dominant. SBOMs appear under the envelope key
`cyclonedxReport`; secrets/SAST findings under `sarifReport`.

### Reusable workflow inputs

| Workflow | Input | Default | Notes |
|----------|-------|---------|-------|
| `precommit.yml`, `commit.yml` | `prepare-cmd`, `prepare-language` | — | [Prepare once](../how-to-guides/build-once.md#configure-shared-preparation) for `node` or `dotnet` with an explicit image and test command or legs. Precommit support is unreleased |
| `precommit.yml`, `commit.yml` | `prepare-test-label` | — | Required with preparation and `test-legs`. Select one matching language and image |
| `precommit.yml` | `test-cmd` | — | enables witnessed BYO test execution |
| `precommit.yml` | `test-legs` | — | witnessed BYO test execution, one leg per language (JSON array); excludes `test-cmd` |
| `precommit.yml` | `coverage-path` | — | coverage file the test command writes |
| `precommit.yml` | `toolchain-image` | — | explicit (digest-pinnable) toolchain |
| `precommit.yml` | `coverage-tolerance` | `1.0` | allowed pct-point drop |
| `precommit.yml` | `coverage-gate` | `gate` | `warn` = ratchet never fails the run |
| `precommit.yml` | `require-intent` | `false` | `true` enforces the change-intent gate; off, the audit records that intent was not checked |
| `precommit.yml` | `include` | — | same contract as `commit.yml`: comma-separated languages, empty auto-detects. A name outside `go`\|`node`\|`nodejs`\|`typescript`\|`ts`\|`python`\|`py`\|`dotnet`\|`csharp`\|`c#` fails the step, and `quality.Check` refuses it too rather than dropping it. An excluded language is named in the evidence (`quality: NOT SCANNED — …`) — a disclosed exemption, not a clean run |
| `commit.yml` | `artifact` | `container` | shape selector: `container`\|`archive`\|`none` |
| `commit.yml` | `dockerfile` | — | container shape only: Dockerfile path relative to the repository root. Empty keeps the module default, `Dockerfile` at the root |
| `commit.yml` | `platform` | — | container shape only: OCI platform the image is built for. Empty keeps the module default, `linux/amd64` |
| `commit.yml` | `build-cmd` | — | consumer build command; required when `artifact=archive` |
| `commit.yml` | `output-path` | — | artifact directory relative to src; required when `artifact=archive` |
| `commit.yml` | `sast-rulesets`, `include`, `test-cmd`, `test-legs`, feeds | — | source-gate passthrough (heavy SAST pack by default) |
| `commit.yml` | `coverage-path` | empty | report written by `test-cmd`, e.g. `coverage/coverage-summary.json`; relative to the test working directory or absolute inside its container. With `test-legs`, use each leg's `coveragePath` instead; combining both is refused |
| `commit.yml`, `commit-monorepo.yml` | `coverage-gate` | `gate` | Compare native or caller-supplied measurements. Use `warn` for advice or an empty string to disable lookup |
| `commit.yml` | `coverage-tolerance` | `1.0` | allowed pct-point drop; only used with `coverage-gate` |
| `commit.yml` | `toolchain-image`, `fail-on`, DT vars | — | as above |

**The defaults above describe the working source.** In v6.5.1 commit lookup
was opt-in, native tests lacked comparison, and the precommit starter excluded
main pushes. See the [upgrade notes](../../CHANGELOG.md#unreleased).

GitHub Actions looks back through up to 30 successful default-branch pushes
of the same caller and selects an earlier retained measurement for this job
and app. Azure templates look for the previous successful non-PR build of
the same definition on `COVERAGE_BRANCH` (default `refs/heads/main`). An
initial run with no eligible measurement can seed the baseline. A failed
lookup or invalid evidence blocks a gated comparison. Inspect warnings when
artifacts expire or a workflow name, app ID or definition changes.

Both native and caller-supplied tests compare every previously measured
language. A drop greater than the tolerance, a missing language or an
unusable supplied baseline fails in `gate` mode. In `warn` mode the module
reports the problem. A new language joins on its first measured successful
push. A relative threshold permits successive small drops. Keep your
absolute minimum. Set `coverage-tolerance` to `"0"` to reject any drop.
Generated Go clients that omit zero-valued options can use `NoCoverageDrop:
true` when calling Stage 2 or quality directly.

For custom commands, provide a supported report such as
Vitest's `json-summary` at `coverage-path` or per-leg `coveragePath`.
See [setup and verification](../how-to-guides/use-complete-pipeline.md#coverage-baseline-and-enforcement).

### Reusable workflow outputs

Read `needs.<job>.outputs.*` in a dependent job. Use `if: always()` for
diagnostics after a gate failure. Require a successful job and an explicit
`passed == 'true'` before deploying. A skipped or cancelled job can leave
outputs empty. See [the report handoff contract](../decisions/ADR-006-the-consumer-publishes-release-reports.md).

The repository-mode precommit and commit workflows share these outputs.

| Output | Value | Notes |
|--------|-------|-------|
| `evidence-artifact` | `commit-evidence-<sha>` / `precommit-evidence-<sha>` | check the upload succeeded before downloading by name (`combined-evidence.json`, `findings.sarif`, `sbom.cdx.json`, `comment.md`). 90-day retention — publish elsewhere for anything longer-lived |
| `concerns-artifact` | `commit-concerns` / `precommit-concerns` | name of the uploaded [findings-by-concern](./findings-by-concern.md) artifact: `concerns/index.json` and one JSON file per concern with its findings and the run. Empty when nothing was uploaded |
| `passed` | `true` \| `false` | combined verdict. Commit also requires a successful candidate upload for `container` or `archive` |
| `findings-count` | integer | total findings across all gates |
| `findings-by-severity` | compact JSON object | e.g. `{"HIGH":2,"LOW":5}` |
| `coverage-ratchet` | string | `pass` \| `fail` \| `skipped:<reason>`, empty when no ratchet ran |
| `gates` | compact JSON array | the full `sources[]` array, including tool, verdict, counts and any scope or outcome metadata the producer supplied |

Commit also returns [`build-artifact` and `build-artifact-id`](../how-to-guides/build-once.md#deploy-the-exact-assessed-bytes)
for the uploaded candidate. Both are empty for `none` or when no candidate
was uploaded. Use the ID to select the exact build.

`check_workflow_output_chain` (`scripts/repo_surface.py`) verifies each
declared output resolves through its job output to a step that actually writes
it — GitHub validates none of that chain and resolves a typo to the empty
string at run time.

### Toolchain resolution (ADR-004)

The generic resolver uses `--toolchain-image` → version files (`.nvmrc` →
`node:<major>-alpine`, `global.json`'s `sdk.version` →
`mcr.microsoft.com/dotnet/sdk:<major.minor>`) → configured defaults. Only an
explicit image can carry a consumer-supplied digest; version-derived references
are composed at run time. In this generic chain, a `global.json` with no
`sdk.version` supplies no SDK choice. `build build-archive` returns a directory,
not an envelope, and cannot attach a resolution warning.

`quality test` records `toolchainFrom` / `toolchainNote` per leg and discloses
version files it read but could not use. Its .NET path differs from the generic
chain:

For **BYO .NET tests**, there is a specialized resolver: unless an explicit
image is supplied, `sdk.version`, then the highest readable literal
`TargetFramework`, then the lowest supported SDK band select a readable SDK tag.
The band rounds up to a supported band, or uses the highest supported band with
a warning when the request exceeds it. A runner-only `global.json` therefore
falls through to TargetFramework detection before the default. Per-leg
`toolchainFrom` / `toolchainNote` disclose that resolution. This differs from
`build-archive`'s generic version-file resolver and from native .NET checks'
digest-pinned images.
Every repository-selected **tool** image is digest-pinned; see
[Runtime tool images](./runtime-images.md).

This chain covers only the container a consumer's own `build-cmd` / `test-cmd`
runs in. `quality check`'s auto-detected lint/test legs run cicd's own commands in
pinned images and ignore `--toolchain-image`; for .NET the pinned SDK band is
chosen from the repository (`global.json` `sdk.version`, else the highest literal
`TargetFramework`) — see
[.NET SDK band selection](./runtime-images.md#net-sdk-band-selection).

### Coverage formats recognized by `quality test`

v8/istanbul `coverage-summary.json` · go `coverprofile` · pytest-cov JSON ·
cobertura XML (coverlet). Format is sniffed from the file at
`--coverage-path`, or at each leg's `coveragePath`. Legs sharing a language are
combined by coverable-line weighting, so `coverageByLanguage` keeps one figure
per language and the ratchet baseline stays comparable; the per-leg figures are
in the envelope's `genericReport` (`genericFormat: byo-test-legs`) alongside the
detected / witnessed / unwitnessed language lists.

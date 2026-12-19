# Application commit evidence

`commit-monorepo.yml` runs the existing commit composite in application mode.
Each app has its own caller workflow and GitHub run. The caller lists the
paths and commands for a Node app, a .NET app or both. Regular callers of
`commit.yml` retain repository mode.

**Check the release before rollout.** The [working source](../../CHANGELOG.md#unreleased)
adds application inventories, licence checks and automatic coverage comparison.
On v6.5.1 these dependency checks are skipped and the bundle has no SBOM.
Keep the repository dependency vulnerability check on both versions.
A passing app run covers the work recorded for that application.

Independent, self-contained app folders can use the ordinary commit module with
`--src ./app-folder`, retaining normal dependency checks and SBOM generation.
The reusable `commit.yml` currently hardcodes `--src .`; it does not yet expose
an app-folder input. Do not assume four calls to it automatically scope four apps.

Copy the [caller template](../../templates/github-actions/commit-monorepo.yml)
once per app. Use a release containing the new workflow and application inputs;
the repository release process updates template and module pins together.

## Inputs and execution

- `app-id`: stable lowercase ID, 1–64 characters, letters/digits/hyphens/underscores.
- `source-paths`: newline-separated literal repository-relative files/folders.
  Include shared code and plugin sources explicitly. Missing/empty paths, globs,
  traversal and the repository root are refused. Include scanner configuration,
  licence files, relevant pipeline/IaC files and policies when they belong in scope.
- `lint-legs`: JSON array of `label`, `language`, `cmd`, `reportPath`, `format`,
  and optional `toolchainImage`. Native formats: `eslint` and `dotnet-format`.
- `test-legs`: existing `label`, `language`, `cmd`, optional `coveragePath` and
  `toolchainImage`. Application coverage paths are literal relative files. A
  declared report must be freshly produced and readable. Omitting coverage
  explicitly leaves it unmeasured; command exit status witnesses test execution,
  not a discovered test count or proof that every source file was exercised.
- Artifact inputs select `archive` or `none` explicitly. Container mode is not
  supported by this initial application workflow.
  Archive output is a newly produced directory under the checkout. A consumer
  command can assemble several app pieces there in a compatible build image.

Each language declared in the command legs must have lint and test
execution. Up to eight legs of each kind are accepted, with unique labels.
Commands include setup and run from `/src` in independent toolchain containers.
They can access the entire checkout to resolve workspace references and build
configuration. Setup state is not shared between legs. Registry credentials use
Dagger secrets, with the existing npm/NuGet feed settings.

Code scanners receive only the declared sources, at their original paths.
Secrets scanning covers the current source snapshot, not Git history. Risk
validation covers declared source/policy inputs. Lint output naming a file
outside the declared scope is rejected, not trimmed into a clean result.
Commands remain caller declarations: this pipeline cannot prove that a consumer
script selected every intended test. There are no custom SBOM commands or
repository-wide dependency scans standing in for app-scoped dependency evidence.

## Dependencies and coverage

Include the project manifests in `source-paths`. For each language in the
test legs, inventory runs once with the first matching toolchain. Package
managers use the full workspace to resolve references. Only manifests inside
the declared paths become entry points.

| Project | Required inputs | What goes into the inventory |
|---|---|---|
| Node | Repository-root npm lockfile or `pnpm-lock.yaml` and a pinned `packageManager` for pnpm | Installed production dependencies reachable from the selected projects, including transitive packages reached through workspace links and installed peers or optional dependencies. Development-only packages and local workspace links are excluded. |
| .NET | Selected `.csproj` files, their project references and access to their feeds | Packages restored into an isolated directory for those projects, including transitive dependencies. Including a test project also includes its packages. |

Node installs run with lifecycle scripts disabled. The workspace install can
require registry access for other apps. Missing roots, unsupported lockfiles
or a failed restore fail the inventory. A successful empty resolution is
recorded with a warning and an explicit empty component list. Review warnings
for missing licence metadata. The inventory describes resolved packages on
the build platform. It does not prove which files shipped inside an archive.

A successful default-branch push with measurements seeds the app baseline.
Keep the caller filename and app ID stable. The [coverage gate](../how-to-guides/use-complete-pipeline.md#coverage-baseline-and-enforcement)
compares each previously measured language. For direct Dagger calls, supply
the app's previous `combined-evidence.json` with `--baseline`.

## Evidence contract

Schema 1.5 adds optional `repo.appId` and `repo.sourcePaths`. Application
aggregation checks checkout provenance and stamps the scope on each part.
The bundle contains `combined-evidence.json`, SARIF with app-specific identities,
`parts/` and machine-readable concern indexes.

- Open `sbom.cdx.json` for the merged CycloneDX inventory. Check
  `concerns/sbom.json` for every expected ecosystem before using a partial
  result. No placeholder is written when no inventory could be produced.
- In `concerns/licenses.json`, inspect the `application-dependencies` rows
  separately from source declarations. The same licence policy applies to both.
  `license-exclude` globs only match source paths. Package declarations stay
  in scope.
- `concerns/sca.json` records `SKIPPED` for application dependency vulnerability
  assessment. The inventory alone cannot answer that question.

`evidence-artifact` names the uploaded bundle, and `concerns-artifact` names
`commit-concerns-<app-id>`, the app's [findings by concern](./findings-by-concern.md).
`passed` is true only when the
pipeline executed, evidence uploaded and all configured gates passed. Module
failures are retained as failed evidence while independent checks continue.
Invalid configuration or an unavailable engine can prevent any bundle; the
workflow fails and does not claim one was uploaded.

Application mode has no report renderer, notification, dashboard, SARIF upload or
dependency-tracking publication. Downstream consumers own presentation and delivery.
There is no automatic affected-app selection, Windows build orchestration or
cross-app aggregation. Archive scans cover output secrets.

## Verification

From the downloaded evidence directory, check the app identity and declared
paths first. Then compare a package that differs between two workspace apps.
Each inventory should show only the version reachable from that app, unless
its dependency graph genuinely needs both.

```bash
jq '{app: .repo.appId, paths: .repo.sourcePaths, passed,
     dependencies: [.sources[] | select(.concern == "sbom" or .scope == "application-dependencies")
                    | {tool, outcome, examined}]}' combined-evidence.json
jq -r '.components[] | .purl // .name' sbom.cdx.json | sort
```

Look for a result for each declared language. An error in one inventory
can leave a usable file from another language. Require the job and overall
verdict to pass before using the package list for release decisions.

The module unit suite exercises configuration, scope boundaries, native lint
parsing, dependency selection and evidence identity. The
[application smoke](../../scripts/smoke/commit-apps.sh) exercises the shared
modules against a pnpm workspace with two apps, shared code and a .NET plugin,
including distinct versions of the same dependency and a failing test command. It requires a working
Docker/Dagger engine.

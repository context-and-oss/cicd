# Findings by concern

Every pipeline run writes `concerns/` into its evidence: an index and one small
JSON file per concern, each carrying that concern's verdict, its findings, the
commit that was scanned and the run that scanned it. The reusable workflows and
the Azure DevOps templates also upload `concerns/` as an artifact of its own, so
a reader, or an agent, can get one run's SAST or SCA findings without
downloading the full evidence archive.

## The artifact

| Pipeline | Artifact name | Workflow output |
|----------|---------------|-----------------|
| GitHub precommit | `precommit-concerns` | `concerns-artifact` |
| GitHub commit | `commit-concerns` | `concerns-artifact` |
| GitHub application commit | `commit-concerns-<app-id>` | `concerns-artifact` |
| GitHub DAST | `dast-concerns-<mode>` | `concerns-artifact` |
| Azure DevOps precommit, commit, DAST | `precommit-concerns-<job attempt>`, `commit-concerns-<job attempt>`, `dast-concerns-<job attempt>` | — |

On GitHub the name carries no commit. A pull request run scans a merge commit
the CI system creates, which cannot be derived from the pull request, so the
artifact is found by its run instead. A re-run attempt replaces the artifact of
the attempt before it, and every file names its attempt. On Azure DevOps a
retried job cannot reuse a name the run already holds, so the job attempt is in
the name.

The artifact holds `concerns/index.json` and the concern files beside it, at the
paths the index names. It is uploaded only when the run produced them; the
`concerns-artifact` output is empty otherwise, and the report names the artifact
only when it exists. Retention is 90 days, like the full evidence archive.

## From a pull request to one concern's findings

The pull request comment ends with a link to the run and a line naming the
artifact. With the GitHub CLI:

```sh
repo=example-org/example-repo
pr=123

# The run that wrote the current precommit comment on the pull request.
run=$(gh pr view "$pr" -R "$repo" --json comments \
  --jq '[.comments[].body | select(startswith("<!-- cicd-pipeline:precommit -->"))] | last' \
  | grep -o 'actions/runs/[0-9]*' | head -n 1 | cut -d/ -f3)

test -n "$run" &&
findings=$(mktemp -d) &&
gh run download "$run" -R "$repo" -n precommit-concerns -D "$findings" &&
jq '{answered: [.concerns[] | {file, outcome, findingsCount}], notAnswered}' "$findings/concerns/index.json" &&
if [ -f "$findings/concerns/sast.json" ]; then
  jq '.findings[]? | {severity, rule, artifactPath, line, message}' "$findings/concerns/sast.json"
else
  echo "This run has no SAST report."
fi
```

From a commit instead, `gh run list -R "$repo" --commit <sha> --json databaseId,workflowName`
lists the runs for it. On a pull request run that is the head commit; the
evidence names it as `run.headSha`, beside `repo.commitSha`, the merge commit
that was scanned.

On Azure DevOps the build summary ends with the same line and an
`az pipelines runs artifact download` command for the build.

## What a concern file says

Each file is versioned `concerns/1.2`, apart from the evidence envelope's own
schema. A minor version only adds optional fields, so a reader of `1.0` reads a
`1.2` file unchanged. A file holds:

- `repo` and, when the pipeline stated it, `run` (`url`, `id`, `attempt`,
  `headSha`): the commit and the run this file belongs to.
- `concern`, `passed`, `outcome`, `examined`, `findingsCount`, `errorsCount`,
  `warningsCount`: the concern's verdict, folded from its tool rows.
- `omitted`: what the concern's tools found and left out of `findingsCount`,
  summed by reason: `suppressed` by the scanned repository (an inline comment,
  or the tool's own ignore or configuration file), or `accepted` by the
  pipeline's caller (an accepted vulnerability, a licence allowed by name).
  Absent when nothing was left out.
- `tools`: one row per tool that answered the concern, each with the `part`
  file under `parts/` its full envelope is in, and, when its producer
  attributed them, that tool's own `errors`, `warnings` and `omitted`.
- `findings`: this concern's findings, most severe first, in the order
  `combined-evidence.json` uses. Each names its tool, rule, location and
  message. A dependency finding also names its `package`, `installedVersion`
  and, when the scanner named one, `fixedVersion`; a licence finding names its
  `package` and `license`. `category` says whether the finding is a security
  finding; see [Only the security findings](#only-the-security-findings).
- `listing`: how many findings are `listed`, how many were `available` before
  this file's cap of 1,000, how many the cap `omitted`, and the `rule` the kept
  rows were chosen by when it removed any.
- `report`, on `sbom.json` only: the bundle file holding the inventory.

`index.json` names the run the same way and lists every answered concern, with
its verdict and `omitted`, and the rest under `notAnswered`.

## Reading a zero

- `outcome: CLEAN` with `examined` beside it: the tools ran over what
  `examined` counts and listed nothing.
- `outcome: SKIPPED`: the check did not run, by choice or because nothing was
  in scope. It is not a clean result.
- `outcome: ERROR`, or `passed: false` with `errorsCount` above zero: the check
  did not produce a usable result. Its findings are not a measurement.
- A concern under `notAnswered` in the index has no file: nothing in this run
  answered it. That is not a clean result either.
- `findingsCount` is what the tools counted and stays authoritative.
  `listing.available` can be lower when a tool reports a count without
  detail this pipeline can read row by row; `listing.omitted` is what the cap
  removed.
- Findings removed by a suppression or an acceptance are not listed and not
  counted. `omitted` says how many, by reason, and the row's `warnings` say
  which and where. A zero `findingsCount` with `omitted` beside it is not a
  clean result.
- A row's `warnings` and `errors` are the texts its counts count. They are
  absent when a producer did not attribute them, which is not the same claim
  as none; the counts still say how many.

Unclassified rows and findings, whose producer declared no concern, are in
`unclassified.json`.

## Only the security findings

A concern says which kind of tool produced a finding, not what the finding is:
`sast` holds a workflow-hygiene note beside an injection flow, and `iac` a
missing resource tag beside a container running as root. Each finding's
`category` says what it is (`security`, `correctness`, `maintainability`,
`style`), and `classificationSource` says who decided:

- `scanner-metadata`: the rule that matched, in its own metadata. Opengrep
  rules, the Roslyn analyzers' rule category, zizmor's audit tags, and cicd's
  infrastructure policies, each of which states a classification.
- `producer`: cicd, from what the tool is, for a tool whose every finding is
  of one kind. Secrets, known vulnerabilities, DAST alerts, and the taint
  scan's untrusted-input flows.

A finding with no `category` is unclassified: nothing that matched it said.
Licence and lint findings are not classified. zizmor tags every audit
`security`, including hygiene audits such as `self-repository`, and its word
is taken; a reader who wants to set those aside filters on severity.

```sh
(
cd "${findings:?}/concerns" || exit 1
jq -c '.findings[]? | select(.category == "security")
       | {concern, severity, tool, rule, artifactPath, line, package, fixedVersion}' \
   ./*.json

# And whether a zero is the whole answer:
jq -c '.concerns[] | select(.concern | IN("sast","sca","secrets","iac","dast"))
       | {concern, outcome, findingsCount, omitted}' index.json
jq '.notAnswered' index.json
)
```


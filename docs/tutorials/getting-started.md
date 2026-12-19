# Getting started

Imagine you're reviewing a pull request. The tests passed. Is the change
ready to merge? In this walkthrough you'll run the tests, change the coverage
requirement, then check the same code for problems the tests can't catch.
You won't need a CI account, a webhook or a change to your own project.

## Try the Go fixture

The fixture is a tiny sample application. It has a test for a division
function and a dependency with a known vulnerability. We'll use it as
input only. There's no need to run the application or install Go.

Start Docker and open a Bash terminal. You'll need Git, the
[Dagger CLI](https://docs.dagger.io/install) (CI uses 0.20.8) and
[jq](https://jqlang.org/) to read JSON. From a directory **outside your
application**, get the release used in this walkthrough.

```bash
git clone --depth 1 --branch v6.5.3 https://github.com/context-and-oss/cicd.git &&
cd cicd
```

Already have that [checkout](../../README.md#availability-and-source-access)?
Start in its root, where you can see both `src/` and `testdata/`. Stay there
for all three examples. The first run downloads tool images and can take
longer than subsequent runs.

### 1. Run one module

A **module** provides functions you can call from your terminal or CI.
Here we ask the `quality` module to lint the sample (look for common
coding mistakes) and run its tests.

```bash
audit=$(mktemp -d) &&
echo "Evidence directory: $audit" &&
dagger -m ./src/quality call check \
  --src ./testdata/go-app --include go --fail-on HIGH \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path "$audit/quality.json" &&
jq '{passed, testsByLanguage, coverageByLanguage, errors, warnings}' "$audit/quality.json" &&
jq -e -s 'length == 1 and .[0].passed == true' "$audit/quality.json" >/dev/null
```

Look for `passed: true`, a passing Go test and 50% coverage. That means
the test exercised half the statements measured in the sample. The JSON
file is the **evidence**. Keep it to understand the result later.

| Part of the command | What it means |
|---|---|
| `-m ./src/quality call check` | Load this module and call its `check` function. |
| `--src ./testdata/go-app` | Check the sample directory. This is the code under review. |
| `--include go --fail-on HIGH` | Select Go and block findings rated HIGH or CRITICAL. |
| `--commit-sha`, `--branch`, `--repo-url` | Label the report. These sample values don't select or download any code. |
| `export --path` | Save the result outside the source tree. |
| `jq` and `jq -e -s` | Show the result, then require exactly one JSON document with `passed` equal to boolean `true`. |

### 2. Raise the coverage requirement

Keep the same code and ask for 100% coverage. **Expect exit status 1**
from the final command.

```bash
audit=$(mktemp -d) &&
echo "Evidence directory: $audit" &&
dagger -m ./src/quality call check \
  --src ./testdata/go-app --include go --fail-on HIGH --min-coverage 100 \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path "$audit/strict.json" &&
jq '{passed, errors, checks: [.sources[] | {tool, passed, outcome}]}' "$audit/strict.json" &&
jq -e -s 'length == 1 and .[0].passed == true' "$audit/strict.json" >/dev/null
```

The test still passes. The `coverage` row says `FAILED` and `errors` gives
the measured and required percentages. Dagger successfully wrote the file.
The last line makes the shell fail on the verdict inside it. That's a
**gate**. The `&&` between commands also stops the sequence if export fails.

### 3. Run the pull request composite

A **composite** connects modules for a common task. `precommit` runs quality
again, adds source security and policy checks, then collects the results
in one directory. You can run it directly without installing a Git hook.
Review the [default scanning rule terms](../../THIRD_PARTY_NOTICES.md#default-semgrep-rules--semgrep-rules-license-v10-not-apache-20)
before running this step.

```bash
audit=$(mktemp -d) &&
echo "Evidence directory: $audit" &&
dagger -m ./src/composites/precommit call run \
  --src ./testdata/go-app --fail-on HIGH \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path "$audit/precommit" &&
jq '{passed, errors, warnings, checks: [.sources[]? | {tool, passed, outcome}]}' \
  "$audit/precommit/combined-evidence.json" &&
jq -e -s 'length == 1 and .[0].passed == true' "$audit/precommit/combined-evidence.json" >/dev/null
```

Run `cat "$audit/precommit/comment.md"` to read the pull request summary.
Compare the **Tests** row with **SCA** (software composition analysis,
which checks dependencies). Here's what to expect across the three runs.

| Run | Go test | Overall verdict | Why |
|---|---|---|---|
| `quality check` | Pass | Pass | The sample meets the default quality requirements. |
| Same check with `--min-coverage 100` | Pass | Fail | Coverage is 50%. |
| `precommit run` | Pass | Fail | The 100% requirement is gone. A dependency finding reaches the HIGH threshold. |

Look for `go-test` passing and a `trivy` row with `FINDINGS` in the JSON.
Findings can change as the vulnerability database changes.

## Read a verdict

For a single check, open its JSON file. For a composite, start with
`combined-evidence.json`. Read `passed` for the overall decision and
`sources` for each tool's result. Check `errors`, `warnings` and the
scope of the run even when the job passes.

| What happened? | Where to look |
|---|---|
| Dagger stopped before exporting | Check the terminal error, Docker, access to the module and downloads. There is no verdict to accept. |
| A tool reported `ERROR` | Read `errors` and the individual report listed in `parts/index.json`. Fix the failed run before interpreting a zero count. |
| A tool reported `FAILED` | Read the test results or coverage threshold. The tool ran and the code failed a requirement. |
| A check reported `FINDINGS` | Review the findings and threshold. `passed` tells you whether they block the job. |
| A result is missing or `SKIPPED` | Read `warnings` and `concerns/index.json`. Confirm the required tools and tests actually ran. |

Setting `--fail-on NONE` lets findings through. A required scanner that
couldn't run still fails the check. See [severity thresholds](../how-to-guides/use-complete-pipeline.md#tune-the-gate)
and [findings by concern](../reference/findings-by-concern.md).

## How the pieces fit

| What you call | What you get | What to do with it |
|---|---|---|
| A check such as `quality check` | One JSON file | Read `passed` and check the scope. |
| A build such as `build build` or `build build-archive` | A container or directory | Pass it to the next function in your pipeline. |
| A group such as `stage-2 run` or `stage-4 run` | A list of evidence files | Use the source checks or container checks in a custom pipeline. |
| `composites/precommit run` or `composites/commit run` | An audit directory | Read `comment.md` and gate on `combined-evidence.json`. |

## Run your first check

Switch to the root of a **trusted application repository**. Follow the
[quality example](../../README.md#run-your-first-check). It changes `-m` to a
released module address and `--src` to `.`, so your code stays in your
repository. Use a credential-free URL and check the detected languages
and [test counts](../how-to-guides/use-individual-modules.md#quality).

## Move the checks into CI

Choose the smallest change that helps your team.

- **Keep your current pipeline.** [Add one module](../how-to-guides/use-individual-modules.md)
  alongside an existing job. [Compare the two](../how-to-guides/adopt-incrementally.md)
  on the same commits before retiring any existing check.
- **Start with the standard workflows.** Use `precommit` for pull requests.
  After merge, `commit` repeats the source checks and can build and check
  what you ship. [Choose a build](../../README.md#choose-the-commit-pipeline),
  then follow the [GitHub Actions](../how-to-guides/use-complete-pipeline.md#github-actions)
  or [Azure DevOps](../how-to-guides/use-complete-pipeline.md#azure-devops) instructions.
- **Control the order yourself.** [Combine a few checks in a script](../how-to-guides/mix-and-match-modules.md)
  or [pass build outputs between Dagger modules](../how-to-guides/build-your-own-pipeline.md).

Before making a job required, [try a failing test in a pull request](../how-to-guides/use-complete-pipeline.md#verify-the-handoff).
Confirm that the job fails, the evidence is available and the fixed test passes.

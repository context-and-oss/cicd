# Run the pipeline locally

Use the precommit composite before pushing. It reads your working tree, so
uncommitted edits, local environment differences and CI inputs can change the
result. A local pass alone cannot establish what ran on a pull request.

## Prerequisites

You need Git, Bash, [Dagger](https://docs.dagger.io/install) (CI uses 1.0.1),
a running Docker-compatible daemon and [jq](https://jqlang.org/). Check them
with `git --version`, `bash --version`, `dagger version`, `docker info` and
`jq --version`. Go runs inside containers for this path. Review the
[default SAST rule terms](../../THIRD_PARTY_NOTICES.md#default-semgrep-rules--semgrep-rules-license-v10-not-apache-20)
and run only on a trusted checkout.

## First-time setup

From the **application root**, set `CICD_SOURCE` to a separate
[cicd checkout](../../README.md#availability-and-source-access). These examples
assume sibling directories. If you already manage hooks, integrate the runner
into your existing pre-push hook and leave `core.hooksPath` unchanged.

```bash
export CICD_SOURCE="$PWD/../cicd"
mkdir -p scripts
cp -i "${CICD_SOURCE:?}/templates/local/scripts/cicd-prepush" scripts/cicd-prepush
chmod +x scripts/cicd-prepush
```

By default the runner uses the pinned remote module, or an in-tree module
when `./src/composites/precommit/dagger.json` exists. To use the separate
checkout for module resolution too, set
`export CICD_PRECOMMIT_MODULE="$CICD_SOURCE/src/composites/precommit"`.
Remote dependencies may still need read access.

## Run the pre-push entrypoint

```bash
./scripts/cicd-prepush
```

By default the runner blocks at `HIGH`. It grades
`./out/prepush-evidence/combined-evidence.json` and prints findings and errors
on failure. Keep the output directory out of version control. The current
runner removes the old verdict before calling Dagger. Give parallel invocations
distinct `CICD_OUT` directories. For a fresh bundle, including all supporting
files, or when using an older copy, use a new directory each time.

```bash
audit=$(mktemp -d) && CICD_OUT="$audit" ./scripts/cicd-prepush
```

For advisory feedback, run `CICD_PREPUSH_MODE=advisory ./scripts/cicd-prepush`.
This sets `--fail-on NONE` and lets a valid false verdict through, including
an evidence-reported non-run. Setup, diff and export failures still block,
as do missing or malformed verdicts.

### Install the optional hook

Check `git config --get core.hooksPath` and `.git/hooks/pre-push` first.
If neither is in use, run the following in the application repository.

```bash
mkdir -p .githooks
cp -i "${CICD_SOURCE:?}/templates/local/githooks/pre-push" .githooks/pre-push
chmod +x .githooks/pre-push
git config --local core.hooksPath .githooks
```

The setting applies to this clone. Keep the CI check required on the server.
To bypass one local push, use `SKIP_CICD_PREPUSH=1 git push`. To undo the
setting above when there was no previous override, run
`git config --local --unset core.hooksPath`.

### The change-intent gate is opt-in

The runner does not require a change-intent artifact unless you ask it to:

```bash
CICD_REQUIRE_INTENT=1 ./scripts/cicd-prepush
```

That gate asks whether your change carries an artifact saying *why* it exists (a
spec, a capsule, a `*.intent.md`, a `.changes/` entry) and whether that artifact
is coupled to the files you touched. It gates a team practice rather than the
code, so it is off by default — turn it on when your team writes these and wants
them enforced locally before the PR does it.

Off is never silent. Every run prints which state it is in, and the evidence
carries `intent-gate: NOT REQUIRED …` among its warnings when the gate was not
asked, so a clean local run never implies the gate passed. Note the flag only
exists from the release that introduced it: an older pinned composite rejects it
loudly rather than dropping it.

### Change scoping

The runner scopes the diff-driven gates — the risk infra scan, and the intent
gate when you turn it on — to what your change touches, so you see "is *my*
change clean?" rather than the whole repo's backlog. It figures the diff out for
you — you never pass `--diff` by hand:

- **Branch with commits** — scopes to `base...HEAD` (what you are about to push).
- **No commits ahead of the base** — falls back to the tracked working-tree
  diff. Untracked files are absent from this diff. If a committed diff exists,
  further edits are absent from it too. Source checks still read the working tree.
- **Clean tree on the default branch** — no diff, so the gates audit everything
  (on the default branch you want the full picture).
- **No base resolves** — no diff, full audit; the run prints
  `Change scope: full audit (no diff base resolved)`.
- **A selected base has no merge base, or diff fails** — execution stops,
  including in advisory mode. A shallow clone is not silently treated as a full audit.

The base is auto-detected (`origin/HEAD`, then `origin/main`, then `main`).
Override it, or force a full audit, with one env var:

```bash
CICD_DIFF_BASE=origin/develop ./scripts/cicd-prepush   # diff against a different base
CICD_DIFF_BASE=none ./scripts/cicd-prepush             # force a full-repo audit
```

`CICD_INCLUDE` selects quality languages only, not directories or every scanner.
`CICD_SRC` selects the supplied source tree; a narrowed tree is not a repository-wide
audit. Inspect warnings and per-source scope/examined metadata even on passing runs.

---

## Working on cicd itself

Switch to the **cicd checkout root** for the rest of this guide. Here
`make install-hooks` installs the repository's own Go-scoped adapter and
`make check-hooks` verifies it. Use [the contributor prerequisites](../../CONTRIBUTING.md#prerequisites)
for source development. Run unit tests before `scripts/ci/dagger-develop.sh` because
generated SDKs can interfere with the unit-test build. The application setup
above does not need SDK generation.

## Run individual modules

These are **inspection examples**, not CI gates. Run them from the **cicd source
checkout root**. To gate, remove prior outputs, stop on export failures and grade
each fresh required envelope with `jq -se 'length == 1 and .[0].passed == true'`.

```bash
SHA="local"
BRANCH="main"
REPO="https://example.com"

# Code quality — lint + unit tests
dagger -m ./src/quality call check \
  --src ./testdata/go-app \
  --commit-sha "$SHA" --branch "$BRANCH" --repo-url "$REPO" \
  export --path /tmp/evidence-quality.json

# Security — SAST, secrets, vulnerability scan
dagger -m ./src/security call scan-source \
  --src ./testdata/go-app --fail-on NONE \
  --commit-sha "$SHA" --branch "$BRANCH" --repo-url "$REPO" \
  export --path /tmp/evidence-security.json

# Risk — OPA policy gate (reads committed findings.json/decisions.json)
dagger -m ./src/risk call validate \
  --source ./testdata/go-app --fail-on NONE \
  --commit-sha "$SHA" --branch "$BRANCH" --repo-url "$REPO" \
  export --path /tmp/evidence-risk.json

# Build — OCI image build
dagger -m ./src/build call build \
  --src ./testdata/go-app \
  --commit-sha "$SHA" --branch "$BRANCH" --repo-url "$REPO"
```

Use `--fail-on NONE` during exploration — findings will not fail the gate, so you can
inspect output without being blocked. Switch to `--fail-on HIGH` to replicate the CI gate.

`NONE` covers findings only. A step that could not run — a linter whose config the
consumer's repo does not satisfy, a scanner that could not reach its database, a
test project that produced no results — still reports `passed: false` at `NONE`,
with the cause in `errors[]`. That is deliberate: the threshold a team sets while
onboarding is exactly when nobody yet knows what a working run looks like, so it
must not be the setting that hides a tool examining nothing.

---

## Run the full pre-commit pipeline

The `composites/precommit` module wires quality + security + risk + evidence aggregation
into a single call. This is what Stage 2 runs in CI.

```bash
bash scripts/ci/dagger-develop.sh src/composites/precommit   # once

dagger -m ./src/composites/precommit call run \
  --src ./testdata/go-app \
  --fail-on NONE \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path ./out/smoke-evidence
```

Inspect the combined output:

```bash
jq '{passed, outcome, findingsCount, errors, warnings}' ./out/smoke-evidence/combined-evidence.json
```

The exported directory includes [individual parts and concern summaries](../reference/index.md#read-a-verdict) alongside these reports.
- `combined-evidence.json` — merged pass/fail envelope across all modules
- `findings.sarif` — concatenated SARIF from security, quality, and infrastructure-policy scanners
- `sbom.cdx.json` — merged CycloneDX bill of materials

---

## Run against different language fixtures

The `testdata/` directory has fixtures for all supported languages:

```bash
# Node.js
dagger -m ./src/composites/precommit call run \
  --src ./testdata/node-app --include node \
  --fail-on NONE \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path ./out/smoke-node

# Python
dagger -m ./src/composites/precommit call run \
  --src ./testdata/python-app --include python \
  --fail-on NONE \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path ./out/smoke-python

# .NET
dagger -m ./src/composites/precommit call run \
  --src ./testdata/dotnet-app --include dotnet \
  --fail-on NONE \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path ./out/smoke-dotnet
```

---

## AI risk scan (risk module only)

These local module paths assume the cicd checkout. To assess your own trusted
project, switch to its root and replace `-m ./src/risk` with `-m "$CICD_SOURCE/src/risk"`.

`validate` reads existing findings without AI discovery. `scan` is opt-in and
requires configured LLM access. It sends selected source files in full up to the
prompt budget; `scan-manifest.json` records the selection. Review
[what reaches the model](../../src/risk/README.md#what-the-scan-sends-to-the-model)
and authorize that submission before invoking it.

**Option A — Claude API key (simplest)**

```bash
# Set ANTHROPIC_API_KEY through your approved local secret mechanism; do not commit it.

dagger -m ./src/risk call scan \
  --source . \
  export --path .
# Writes findings.json and decisions.json to the repo root
```

**Option B — Claude CLI subscription (no API key)**

```bash
# Export and start the proxy once
dagger -m ./src/risk call proxy export --path ./claude-proxy.js
npm install -g @anthropic-ai/claude-code                 # once
export CICD_RISK_PROXY_TOKEN="$(openssl rand -hex 32)"   # the proxy refuses to start without it
node claude-proxy.js                                     # leave running in a separate terminal

# Run the scan from a shell with the same CICD_RISK_PROXY_TOKEN
dagger -m ./src/risk call scan \
  --source . --use-claude-cli \
  --llm-token env://CICD_RISK_PROXY_TOKEN \
  export --path .
```

The token reaches Dagger as a secret and the proxy only as a bearer header; the
proxy refuses any request without it, and runs the CLI with its tools and
session persistence switched off. What it refuses, and which files a scan sends,
is in the [risk module README](../../src/risk/README.md#what-the-scan-sends-to-the-model).
Scan a checkout or a `git archive` export: a `git worktree` is refused, because
its ignore rules live in metadata Dagger does not mount.

> **Linux note:** The proxy listens on `localhost:4000`, but Dagger containers use
> `host.docker.internal` (Docker Desktop only). On Linux, pass
> `--llm-url http://localhost:4000 --llm-token env://CICD_RISK_PROXY_TOKEN`
> instead of `--use-claude-cli`.

After scanning, review `decisions.json`, then export and gate fresh validation:

```bash
mkdir -p ./out && rm -f ./out/evidence-risk.json &&
dagger -m ./src/risk call validate \
  --source . --fail-on HIGH \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path ./out/evidence-risk.json &&
jq -se 'length == 1 and .[0].passed == true' ./out/evidence-risk.json > /dev/null
```

---

## Run unit tests (no Dagger required)

Internal packages and module pure helpers are tested with plain `go test`:

```bash
# Internal shared packages
(cd src/internal && go test ./...)

# Every module's pure helpers, in one command — the canonical runner. Walks
# the defended inventory, runs each module's complete -tags unit_test suite,
# and fails if a module with test files executes zero tests.
make test-module-units
```

To iterate on a single module, run its suite directly. `GOWORK=off` is
required: each Dagger module has its own `go.mod` and the repo-root `go.work`
deliberately lists only `src/internal`, so without it Go resolves the wrong
workspace and refuses before compiling.

```bash
# risk module pure helpers (parsing, scoring, rendering)
(cd src/risk && GOWORK=off go test -tags unit_test ./...)
```

---

## Inspect available functions

List every callable function in a module without running anything:

```bash
dagger functions -m ./src/risk
dagger functions -m ./src/quality
dagger functions -m ./src/composites/precommit
```

---

## Related

- [Pre-commit Quality Gates](../explanation/continuous-delivery/quality-gates/precommit-gates.md) — why Stage 2 exists
- [AI Risk Analysis](../explanation/continuous-delivery/security/risk-analysis.md) — how the risk module works
- [risk module README](../../src/risk/README.md) — risk-specific usage
- [security module README](../../src/security/README.md) — security-specific usage

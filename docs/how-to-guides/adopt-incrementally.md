# Adopt cicd incrementally

Run one cicd check alongside its counterpart on the same commits. Compare the
reports, then make the new check required while you still have a fallback.

> **Concepts first?** The [migration map](../explanation/migrating-to-cicd.md)
> explains the ownership model and before→after shape. The exhaustive per-step
> lookup is the [step-mapping reference](../reference/step-mapping.md). This
> page is the *doing*.

## Prerequisites

1. An existing GitHub Actions or Azure DevOps pipeline in the repo.
2. Docker + the Dagger CLI available on the runner (the templates install the
   CLI for you).
3. **Module-source access.** Public modules support anonymous fetching; private
   copies require read-only access. Verify the release and platform workflow/action
   access policy. See
   [availability and source access](../../README.md#availability-and-source-access)
   for the separate-checkout/local-`-m` path. Feed tokens do not grant source access.
   Azure DevOps PR comments need the separate setup in
   [set up ADO authentication](set-up-azure-devops-auth.md).
4. Review the runtime [Semgrep Rules License restrictions](../../THIRD_PARTY_NOTICES.md#default-semgrep-rules--semgrep-rules-license-v10-not-apache-20)
   before executing SAST, including through composites.

## Which path fits my repo?

Decide before editing anything:

| If you… | Path | Start at |
|---------|------|----------|
| Want the whole gate and are on GitHub Actions / ADO | **Templates** | [Use the complete pipeline](use-complete-pipeline.md) — then skip to [Verify](#step-4-verify-and-widen) |
| Want to hand over **one stage at a time** and keep the rest | **Incremental** (this guide) | [Step 1](#step-1-pick-the-first-stage-to-hand-over) |
| Have a repo-specific order, approvals, or custom reporting | **Custom** | [Build your own pipeline](build-your-own-pipeline.md) |

## Step 1: Pick the first stage to hand over

This example uses **source security scanning** because it needs no built
artifact. Check the [step mapping](../reference/step-mapping.md) for differences
from your existing tools. On .NET projects, review [what gets built](../../src/security/README.md)
before running it. For tests or lint see [quality](use-individual-modules.md#quality).

## Step 2: Add the cicd call alongside your pipeline

Add one job that calls `security.scan-source` — **do not delete anything yet**.
Running both gives you evidence to compare before switching.

On GitHub Actions, add this job under `jobs:` in your existing workflow.

```yaml
  cicd-security:
    runs-on: ubuntu-latest
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@v4
      - name: Install Dagger
        # Checksum-verified download, no `curl install.sh | sh`.
        uses: context-and-oss/cicd/.github/actions/install-dagger@v6.5.3
        with:
          version: 0.20.8
      - name: cicd security scan (shadow)
        run: |
          rm -f ./evidence-security.json
          dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-source \
            --src . --fail-on HIGH \
            --commit-sha "$GITHUB_SHA" \
            --branch "$GITHUB_REF_NAME" \
            --repo-url "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
            export --path ./evidence-security.json
      - name: Save shadow evidence
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7
        with:
          name: cicd-security-${{ github.run_id }}-${{ github.run_attempt }}
          path: ./evidence-security.json
          if-no-files-found: error
```

In Azure DevOps, set `DAGGER_VERSION` to `0.20.8`, include the
[installer step](../../templates/azure-devops/commit.yml), then add these steps
under `steps:` in your pipeline.

```yaml
  - bash: |
      set -euo pipefail
      rm -f ./evidence-security.json
      dagger -m github.com/context-and-oss/cicd/src/security@v6.5.3 call scan-source \
        --src . --fail-on HIGH \
        --commit-sha "$(Build.SourceVersion)" \
        --branch "$BUILD_SOURCEBRANCHNAME" \
        --repo-url "$(Build.Repository.Uri)" \
        export --path ./evidence-security.json
    displayName: cicd security scan (shadow)
  - publish: ./evidence-security.json
    artifact: cicd-security-$(Build.BuildId)-$(System.JobAttempt)
```

Download the `cicd-security-…` artifact from the run. Open `evidence-security.json`
and compare the findings, policy thresholds and examined scope on the same revision.

The shadow job deliberately does not grade the verdict: a successful export
can contain `passed: false`. Execution/export failures can still fail the job.
Read `errors[]`, `warnings[]` and per-source scope, examined and rule metadata
alongside `passed`; a passing threshold is not full coverage. `NONE` suppresses
findings, not scanner non-runs.

## Step 3: Verify enforcement before switching

Remove a legacy step only after its equivalent scope, policy and enforcement
are configured **and verified**. A source snapshot does not replace a history
secrets scan or live credential verification; a coverage ratchet does not replace
a minimum; licence warn mode does not replace a blocking policy. Preserve those
protections until parity is demonstrated. After the upload, add this last step in the same job.

```yaml
# GitHub Actions
- name: Enforce the verdict
  run: jq -e -s 'length == 1 and .[0].passed == true' ./evidence-security.json >/dev/null
```

```yaml
# Azure DevOps
- bash: jq -e -s 'length == 1 and .[0].passed == true' ./evidence-security.json >/dev/null
  displayName: Enforce the verdict
```

Verify a known failing case and a passing control. Confirm the failure blocks
merge and the report survives. Once the new check is required, retire only
the equivalent legacy step. Keep the old job definition available for rollback.

## Step 4: Verify and widen

Repeat Steps 1–3 for the next stage, in rough value order:

1. **Source security** (`security.scan-source`) — done above.
2. **Quality** (`quality.check`, or `test-cmd` / `test-legs` to witness your
   own tests — `test-legs` for one command per language in a polyglot repo).
3. **Build + SBOM + image scan** (the `commit` stage, `artifact` shape per your
   repo — see [Which shape is my repo?](../explanation/migrating-to-cicd.md#which-shape-is-my-repo)).
4. **Notify** (`notify.github` / `notify.ado` PR comments; `notify.teams`).

When most stages are cicd-owned, collapse them into the composite caller
(`precommit.yml` + `commit.yml` from `templates/`) so you run one gate instead
of N jobs — [Use the complete pipeline](use-complete-pipeline.md). Retain
consumer-owned protections that the composites do not equivalently enforce.

## Order of operations (agent checklist)

1. Confirm authorized read access to the module source and platform sharing policy.
2. Identify the legacy step to replace via the [step-mapping reference](../reference/step-mapping.md).
3. Add the cicd call **alongside** (Step 2) — never delete first.
4. Compare evidence output against the legacy step.
5. Delete only the legacy protection whose scope, policy and enforcement have verified parity (Step 3).
6. Repeat for the next stage; collapse into the composite once most are covered.

## Related

- [Migration map](../explanation/migrating-to-cicd.md) — the conceptual before→after.
- [Step-mapping reference](../reference/step-mapping.md) — exhaustive per-step lookup.
- [Use the complete pipeline](use-complete-pipeline.md) — the end state.
- [Set up Azure DevOps authentication](set-up-azure-devops-auth.md).

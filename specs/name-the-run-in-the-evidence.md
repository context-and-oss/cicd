# Name the run in the evidence, and file intent under its own concern

## Goal

A reader holding only `combined-evidence.json` from a pull request run must be
able to tell which CI run produced it and which commit the pull request head
was. Before this change the file carried `repo.commitSha` and nothing about the
run. On a `pull_request` event that SHA is the merge commit the CI system
synthesised, which appears nowhere in the pull request's history, so the
document could be matched neither to its run nor to the commit a reviewer
pushed.

Separately, the intent gate declared no concern, so its verdict was filed under
`unclassified` in `concerns/` and in the comment's concern table. That reads as
a producer nobody converted, when the gate answers one well-defined question.

This is the first of several changes toward a machine-readable evidence
interface beside the full CI archive. Per-finding concerns, findings inside the
concern files, typed omissions and a separate small artifact are later changes
and are not made here.

## Change locations and reason

- `src/internal/evidence/schema.go` (and every synced copy, via
  `make sync-schema`) — `ConcernIntent` (`"intent"`), and `Envelope.Run`, a
  `RunIdentity` block with `url`, `id`, `attempt` and `headSha`. Schema 1.9.0,
  a minor bump: one optional property and its nested struct. The schema gate
  rejects a version bump that adds no property, which is why the enum value and
  the run block ship together. `src/risk/schema.go` is a hand-maintained trim
  that `make sync-schema` does not regenerate, so its version constant is moved
  by hand; risk writes no run block.
- `src/internal/evidence/schema.json`, `schema_version_test.go`,
  `schema_json_test.go` — the `runIdentity` definition, the `intent` enum
  value, the version const and the 1.9.0 shape row.
- `src/cross-cutting/intent/main.go` — `buildEnvelope` and
  `buildNotRequiredEnvelope` both declare `ConcernIntent`, and `markNonRun`
  leaves it in place, so a required check, a switched-off one and one that
  could not complete are all filed under intent.
- `src/cross-cutting/evidence/concerns.go` — `ConcernIntent` is the last entry
  of `concernOrder`, after coverage, so adding it moved no existing row and a
  diff between bundles from before and after shows one new line.
  `findingmetadata.go` admits the value in its allowlist.
- `src/cross-cutting/evidence/runidentity.go` — `ciRunIdentity` builds the run
  block from what `Wrap` was told. It is untagged because `wrap.go` carries the
  Dagger build tag and the unit suite cannot reach it. `wrap.go` gains the
  optional `runUrl`, `runId`, `runAttempt` and `headSha` arguments.
- `src/composites/{precommit,commit,dast}/audittail.go` (synced) — both `Wrap`
  calls take the same run identity, because the second call's bundle replaces
  the first's and a block present only on the first would vanish whenever a
  Teams webhook was configured. `src/composites/commit/app.go` passes it to its
  own `Wrap` call. Each composite entry function gains `--run-id`,
  `--run-attempt` and `--head-sha`.
- `.github/workflows/{precommit,commit,commit-monorepo,dast,dogfood-precommit}.yml`
  and the Azure DevOps templates — supply the run id and attempt, and the
  pull request head only on a pull request run where it differs from the
  scanned commit. The head arrives through the step's `env:` as `PR_HEAD_SHA`
  and is appended from inside a conditional, since an unset value is empty on
  GitHub and its own literal macro text on Azure DevOps. `scripts/repo-inventory.json`
  declares `--head-sha` a guarded flag so the surface check holds that shape.
- `src/notify/render.go` — the comment names the head commit beside the scanned
  one when the run block states a head that differs. `concernreport.go` labels
  the intent concern.

## Bounded change

- `repo.commitSha` keeps its meaning: the commit that was scanned. The head
  commit is an addition, not a replacement.
- The run block is written by the aggregator only. Module envelopes never carry
  it.
- Only the intent gate gains a concern. The Teams delivery envelope and the
  "no artifact was built" attestation stay unclassified, because neither
  answers a question a report reader asks.
- No verdict, `passed`, outcome or count changes.

## Invariants

- Every run field is what the caller stated, and nothing is derived. A field
  nobody stated is absent rather than `""` or `0`, and when none was stated the
  `run` property is absent from the encoded document, never an empty object.
- A negative attempt is refused rather than dropped, since dropping it would
  make a malformed call look like one that never passed the flag.
- A head equal to the scanned commit renders nothing extra in the comment.

## Evidence and checks

- `src/cross-cutting/evidence`: `TestIntentConcernIsIndexedLast`,
  `TestIntentConcernIsNotAnsweredWithoutTheGate`,
  `TestRunIdentityIsRecordedWhenStated`, `TestRunIdentityIsAbsentWhenNotStated`.
- `src/cross-cutting/intent`: `TestIntentGateDeclaresItsConcern`.
- `src/notify`: `TestCommentNamesTheHeadCommitOnlyWhenItDiffers`.
- `src/internal/evidence`: the schema version gate and schema JSON tests.
- `make check-surface` and `make check-ado-templates` for the workflow and
  template wiring.

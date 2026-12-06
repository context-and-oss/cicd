# Say what each tool left out, and whose texts are whose

## Goal

A reader holding one concern file must be able to tell four answers apart:
checked and found nothing, not checked, checked only in part, and found things
that were then left out. The first three were already fields: `outcome`,
`examined` with its `partial` count, and `notAnswered`. The fourth was prose.
On a measured run of this repository's own pipeline the SAST concern reported
fourteen findings while its tools had set aside seven more, Opengrep by inline
suppressions and zizmor by its ignore configuration, and the secrets concern
reported zero beside six findings the scanned tree's Gitleaks configuration
removed. Each fact sat in a warning sentence in a list shared by every tool of
the fused source scan, where nothing said which tool had written which line.

This is the last of the changes toward a machine-readable evidence interface
beside the full CI archive.

## Change locations and reason

- `src/internal/evidence/schema.go`, `schema.json` and every synced copy —
  schema 1.10.0. `SourceStatus` gains `errors` and `warnings`, the row's own
  texts, and `omitted`, a list of `Omission` (`reason`, `count`). Two reasons:
  `suppressed`, removed by a suppression in the scanned repository, and
  `accepted`, removed by an acceptance passed to cicd. That is the split every
  producer can make; which suppression it was stays in the row's warning.
  `Finding` gains `package`, `installedVersion`, `fixedVersion` and `license`.
  `src/risk/schema.go` is outside the generator and its version is moved by
  hand.
- `src/security/sources.go` — `toolResult.Warnings` carries the scanner's
  texts instead of their count, and `perToolSources` puts them, the error text
  and the omissions on the row. The envelope's `warnings[]` is unchanged.
- `src/security/omissions.go` (new) — `sarifSuppressedCount` counts the
  results in a scanner's own SARIF that carry an accepted suppression. Opengrep,
  the Roslyn analyzers and the taint scan keep inline suppressions there, and
  cicd attaches the results Gitleaks and zizmor left out back to their
  documents, so one count answers for all five. The suppression warning uses
  the same count, so the number and the sentence cannot disagree.
  `src/security/main.go` and `archive.go` set `omitted` on each row: that count
  for the SARIF scanners, the accepted vulnerability count for Trivy, and the
  licences allowed by name for the licence scan.
- `src/security/trivyreport.go`, `licensereport.go` — dependency and licence
  findings carry their package, versions and licence as fields.
- `src/quality/checkfold.go`, `byoreport.go`, `src/stage-2/stage2plan.go`,
  `src/cross-cutting/evidence/app.go` — the other fused producers attribute
  their texts to their rows. `src/cross-cutting/evidence/main.go` gives a
  single-row envelope's texts to its row, since the row is the envelope.
- `src/cross-cutting/evidence/concerns.go`, `concernrecords.go` — concern rows
  carry the texts and omissions, and each concern file sums `omitted` by reason
  in a fixed order. Files under `concerns/` move to `concerns/1.1`, an additive
  version.
- `docs/reference/findings-by-concern.md`, `docs/decisions/ADR-006-…`, the
  evidence module guide and the security README describe the fields.

## Bounded change

- No verdict, outcome, count or gate changes. An omission is reported beside
  the count it was left out of, and the count keeps its meaning.
- The envelope's `warnings[]` and `errors[]` are unchanged, and so is every
  warning sentence.
- Producers that do not attribute their texts leave the row's lists absent,
  which is not the same claim as none; the counts beside them still say how
  many.
- The frozen-SBOM rescan reports its accepted vulnerabilities in its warning
  only. Its envelope has no per-tool row to carry a count.

## Invariants

- A row's `warningsCount` and `errorsCount` equal the lengths of its texts when
  it carries them.
- A row's texts are the same strings the envelope carries.
- `omitted` lists only reasons with a positive count, and is absent otherwise.
- A reason the aggregator does not know is kept in the concern's sum, after
  the known ones.

## Evidence and checks

- `src/internal/evidence`: the schema version gate and schema JSON tests.
- `src/security/omissions_test.go`, `src/quality`
  `TestCheckFoldRowsCarryTheirOwnTexts`, `src/cross-cutting/evidence`
  `TestAConcernFileSaysWhatItsToolsLeftOut` and
  `TestOmissionsFoldInAFixedOrderAndKeepWhatTheyCannotName`, and the updated
  stage-2 and combined-envelope tests.
- This pull request's dogfood run: this repository has suppressed and
  accepted findings, and its concern files must show them as `omitted`.

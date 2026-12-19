# Every finding names its concern

## Goal

A reader holding `combined-evidence.json` must be able to ask "which of these
findings are SAST?" and get an answer. Before this change they could not. The
source rows each declared a concern, but the findings did not, and the two
cannot be joined afterwards: a row is named by cicd (`opengrep`, `trivy`) and a
finding by whatever its report format calls the tool (`Opengrep`, a SARIF driver
name), and one tool name answers two concerns, since Trivy both scans
dependencies and writes the inventory. On a measured run of this repository's
own pipeline, none of the fourteen listed findings carried a concern.

A leg that produced no evidence at all had the same gap one level up. Its
failure was filed as `unclassified`, and every concern it should have answered
was listed under `notAnswered`, which is how a pipeline without that leg reads.

This is the second of several changes toward a machine-readable evidence
interface beside the full CI archive. Putting each concern's findings in its own
file, typed omissions and a separate small artifact are later changes and are
not made here.

## Change locations and reason

A finding is filed under the concern its producer declared, never under one the
aggregator worked out from a tool name, because a lookup table fails silently:
a tool added next year is filed wherever a fuzzy match puts it while the report
still reads as complete. A producer can now say it in three places.

- `src/cross-cutting/evidence/findingconcern.go` (new) and `main.go` — the
  aggregator reads the declaration in this order: on the finding itself, then on
  the SARIF run it came from (`properties.cicdConcern`), then on the envelope
  when the envelope declares a concern of its own. `Envelope.Concern` is set
  only by a module whose work falls under exactly one concern, so inheriting it
  is the producer's statement and not a guess. A finding none of the three
  covers stays without a concern: still listed, still counted, visibly
  unclassified. `knownConcern` reads `concernOrder`, the list the index is
  written from, so a concern added to one is accepted by the other.
  `findingmetadata.go` uses it instead of its own copy of the list.
- `src/security/sarifconcern.go` and `src/quality/sarifconcern.go` (new, synced)
  — `stampSARIFConcern` declares a concern on every run of a document. It
  re-encodes only the top level of each run, so nested values are carried
  through undecoded and a number keeps the digits the tool wrote.
  `scripts/repo-inventory.json` declares the two copies and their tests as
  synced files.
- `src/security/scopesarif.go` (new) — `sourceScanSARIF` and `secretsScanSARIF`
  declare each tool's runs at the one point where it is still known which
  document came from which tool. They are untagged, since `main.go` and
  `archive.go` carry the Dagger build tag and a declaration made inline there is
  one no unit test can reach. `main.go` and `archive.go` call them; the taint
  scan's run is declared as well.
- `src/security/trivyreport.go`, `licensereport.go`, `zapreport.go` — the rows
  these state outright declare `sca`, `licenses` and `dast` on the row.
- `src/quality/checkfold.go` and `lint.go` — every lint run is declared `lint`,
  in the fold that files the leg's row under the same concern, and where each
  lint leg builds its envelope.
- `src/risk/sarif.go` — the policy run declares `iac`. The envelope already
  says so and its findings inherit it; this lets a reader of `findings.sarif`
  alone tell which run answers which question.
- `src/stage-2/stage2plan.go` and `main.go` — each leg names the concerns it is
  called to answer, and `unusableEvidence` files a leg that produced nothing
  under them: on the envelope for one concern, as one failed row each for
  several. The list states what `Run` asks a module for, and it is read only
  when a leg wrote no evidence.
- `scripts/smoke/commit-shapes.sh` and the composite smoke in
  `.github/workflows/ci.yml` — assert on real pipeline output that no listed
  finding lacks a concern.

## Bounded change

- No schema change. `Finding.concern` has existed since schema 1.7 and the
  version stays 1.9.0. The run property is inside a SARIF document the envelope
  carries as raw JSON.
- No verdict, `passed`, outcome or count changes. A finding gains a field, and
  no finding is added, removed or regraded.
- The concern a module declares on its rows is unchanged. This change adds the
  same declaration to the findings.
- Coverage is not among the concerns a failed leg is filed under, because a
  test leg reports coverage only when something was measured.

## Invariants

- A declaration of the wrong shape is no declaration and costs nothing else. A
  run property that is not a string, or a property bag that is not an object,
  leaves the run's findings listed and unclassified instead of failing the
  document's decode.
- A concern the index has no file for is not carried on a finding.
- A finding's own concern wins over its run's, and its run's over its
  envelope's.
- A fused envelope hands nothing down. Its findings are filed only by what the
  finding or its run declares.
- A document that cannot be stamped is returned exactly as it arrived.

## Evidence and checks

- `src/cross-cutting/evidence`: `findingconcern_test.go`, and
  `TestALegThatProducedNothingIsAnsweredAsError`.
- `src/security`: `sarifconcern_test.go`, `scopesarif_test.go`,
  `findingconcern_test.go`.
- `src/quality`: `sarifconcern_test.go`, `TestCheckFoldDeclaresLintRunsAsLint`.
- `src/risk`: `TestBuildRiskSARIFDeclaresTheRunsConcern`.
- `src/stage-2`: `TestStage2LegsNameTheConcernsTheyAreCalledToAnswer`,
  `TestUnusableEvidenceIsFiledUnderTheLegsConcerns`.
- The precommit composite over the Go and Node fixtures: every listed finding
  carries a concern (`sca` on the first; `lint`, `sca` and `secrets` on the
  second), and the runs in `findings.sarif` carry their declaration.

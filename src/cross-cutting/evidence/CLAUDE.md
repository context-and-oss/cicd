# cross-cutting/evidence

Aggregates one or more evidence envelope files into a combined audit directory. Called by composites after all domain-module evidence files are collected.

## Entry function

```go
func (m *Evidence) Wrap(
    ctx context.Context,
    envelopes []*dagger.File,  // evidence files from domain modules
    commitSha, branch, repoUrl string,
    appId string, sourcePaths []string, // optional, supplied together
    omitSbom bool,                      // optional
    runUrl, runId string,               // optional run identity
    runAttempt int,                     // optional, 1-based; 0 = not stated
    headSha string,                     // optional PR head when it differs from commitSha
) (*dagger.Directory, error)
// Returns directory with: combined-evidence.json, findings.sarif,
//                         sbom.cdx.json (absent under omitSbom),
//                         parts/NN-<module>.json, parts/index.json,
//                         concerns/<concern>.json, concerns/index.json
```

## Run locally

Inspection only, from an authorized checkout's root. CI callers must clean stale
output, fail on export failure, and enforce the fresh combined JSON verdict;
aggregation alone does not fail the caller for a failed evidence gate.

```sh
bash scripts/ci/dagger-develop.sh src/cross-cutting/evidence   # once

# Usually called via a composite, but can be called directly:
dagger -m ./src/cross-cutting/evidence call wrap \
  --envelopes /tmp/quality-evidence.json \
  --envelopes /tmp/security-evidence.json \
  --commit-sha local --branch main --repo-url https://example.com \
  export --path ./audit-out
```

## Key logic

- Accepts single `envelope` inputs only (the multi-lang envelope format was removed — no module ever produced it).
- `combined-evidence.json` — overall pass/fail, total findings, per-severity counts, languages, and per-language coverage across all inputs.
- **`combined.passed` is false when any part produced no result** — outcome
  `ERROR` with a non-empty `errors[]` — whatever that part's own `passed` says
  (`producedNoResult`). Neither half alone: a failing suite under NONE carries
  its exit in `errors[]` and stays a pass; notify's lost card is `ERROR` with
  `warnings[]` only and stays a pass. See
  [specs/a-part-that-produced-no-result-fails-the-run.md](../../../specs/a-part-that-produced-no-result-fails-the-run.md).
- `combined.findings` optionally carries per-finding concern, category,
  subcategories, confidence, CWE identifiers and classification source (schema
  1.7). `findingmetadata.go` reads the allowlisted `cicdFindingMetadata` SARIF
  result property emitted by security; malformed/absent metadata leaves a
  finding unclassified, never omitted. Explicit producer fields pass through.
  No category/confidence is inferred from tool name, severity or SARIF precision.
  A category is taken only with a named `classificationSource`:
  `scanner-metadata` (the matching rule's own metadata) or `producer` (cicd,
  from what the leg is, for a tool whose every finding is of one kind).
  These fields do not affect counts/gates or existing ordering priorities;
  metadata is a final deterministic tiebreak, and list fields participate in
  the serialized deduplication key. See
  [finding metadata](../../security/README.md#finding-classification-metadata).
- **A finding's concern is declared by its producer, never matched from a tool
  name here.** `findingconcern.go` reads it in this order: the finding itself,
  then `properties.cicdConcern` on the SARIF run it came from, then
  `Envelope.Concern` when the envelope declares one of its own (a module whose
  work falls under exactly one concern). A fused envelope hands nothing down. A
  finding none of them covers stays unclassified: listed, counted, and visible
  as such. A malformed declaration is no declaration and never costs the
  finding. `knownConcern` reads `concernOrder`, so the list a finding is checked
  against is the list the index is written from. See
  [specs/every-finding-names-its-concern.md](../../../specs/every-finding-names-its-concern.md).
- `combined.run` — the CI run that assembled the bundle: `url`, `id`,
  `attempt` and `headSha` (schema 1.9). Written by this aggregator only, from
  what `Wrap` was told; module envelopes never carry it. `repo.commitSha` keeps
  naming the scanned commit, which on a pull request run is a synthesised merge
  commit, so `headSha` names the pull request head beside it. A field nobody
  stated is absent, and with none stated the `run` property is absent — never
  an empty object or zeros. The logic is `ciRunIdentity` in the untagged
  `runidentity.go`, so the unit suite reaches it. See
  [specs/name-the-run-in-the-evidence.md](../../../specs/name-the-run-in-the-evidence.md).
- `concerns/` — the run re-indexed by the question each row answers:
  `concerns/<concern>.json` per answered concern, an `unclassified.json` for
  rows and findings whose producer declared no concern, and
  `concerns/index.json` listing the answered concerns in `concernOrder` with
  the rest under `notAnswered`. `intent` is the eleventh concern, last after
  `coverage`. Each file (schema `concerns/1.2`) names the checkout and the run,
  the concern's verdict and tool rows with their `part` pointers, and that
  concern's own `findings` with a `listing` of how many were listed,
  available and cut by its own cap of 1,000. The per-concern lists are a
  partition of the merged list before the combined cap, in the same order
  (`concernrecords.go`, `TestConcernFindingsPartitionTheMergedList`), so a run
  whose lint rows fill the combined list still lists every SAST finding in
  `concerns/sast.json`. `sbom.json` points at `sbom.cdx.json` when it was
  written. Each tool row carries its own `errors`, `warnings` and `omitted`
  when its producer attributed them, and the concern sums `omitted` by reason
  (`foldOmitted`), so a zero `findingsCount` beside suppressed or accepted
  findings does not read as clean. The index entries, and the combined
  envelope's `concerns` rollups, carry the same sum. See
  [specs/index-the-evidence-by-concern.md](../../../specs/index-the-evidence-by-concern.md)
  and
  [specs/concern-files-carry-their-findings.md](../../../specs/concern-files-carry-their-findings.md)
  and
  [specs/say-what-each-tool-left-out.md](../../../specs/say-what-each-tool-left-out.md).
- `findings.sarif` — SARIF 2.1.0 with all runs concatenated. `uniqueRunIdentities`
  then guarantees no two runs share GitHub Code Scanning's (tool driver name,
  `automationDetails.id`) identity — a collision fails the *entire* upload since
  2025-07-22, and the upload step's Advanced-Security tolerance would read that
  refusal as a repo with nothing to report. Producers stamp meaningful ids at the
  source (quality's `stampSARIFAutomationID`); this is the backstop at the one
  seam every run passes through. First run of an identity keeps its bytes; later
  collisions get a deterministic ordinal suffix; unparseable runs pass through
  untouched. See
  [specs/one-sarif-run-per-category.md](../../../specs/one-sarif-run-per-category.md).
  Before that, `withoutAcceptedResults` drops every result an accepted
  suppression covers: Code Scanning ignores `suppressions`, so each one was an
  open alert failing the PR check on a decision already recorded. The
  disclosure stays in `warnings[]` and in `parts/`. See
  [specs/honor-accepted-sarif-suppressions.md](../../../specs/honor-accepted-sarif-suppressions.md).
- `sbom.cdx.json` — CycloneDX 1.5 with all components and vulnerabilities merged.
- `parts/NN-<module>[-<tool>].json` — each input envelope, byte-for-byte as the
  module produced it, numbered in the order the composite collected them. The
  merged documents answer "what did the pipeline find"; these answer "what did
  each part of it do", which no merge can reconstruct once the rows are pooled.
  Names are sanitised to `[A-Za-z0-9-_]` (a module or tool name reaches this
  from tool output, so it must become a filename, never a path).
- `parts/index.json` — the manifest for the above: file, module, stage, tool,
  verdict, counts and byte size per part. It exists so a *missing* part is
  detectable: a bundle assembled from four envelopes when five modules ran looks
  exactly like a bundle from a four-module pipeline.
- `<tool>-output.txt` — for any **failed** step that captured raw stdout+stderr in its envelope's `rawOutputRef` (e.g. `byo-test-output.txt`), the verbatim command output, so a failing test is debuggable from the uploaded artifact alone. Absent on green runs; name collisions get a numeric suffix.

## Size, and the 128 MiB wall

Dagger serialises a module function's return value into an output file capped at
128 MiB, and applies the same cap to `File.Contents` on the way in. A formatter
reporting one fixable issue per line can make a bundle exceed it, preventing
`Wrap` from returning a verdict or artifact. The overflow diagnostic
`read function output file: file size 134250496 exceeds limit 134217728`
uses the limit plus one 32 KiB read chunk, not a measurement of the payload.

Three rules follow, and none of them are stylistic:

- **The bundle is written to disk and returned by reference** —
  `dag.CurrentModule().Workdir(auditDirName)` over the `audit/` tree it just
  wrote, never `dag.Directory().WithNewFile()`.
  `WithNewFile` encodes the content inside the returned Directory's ID, so the
  bundle's size becomes the limit on whether the function can return at all.
  Written to the workdir, content moves through the engine filesystem and the ID
  stays a small reference. The combined envelope must still fit the read limit
  when downstream consumers call `.File("combined-evidence.json").Contents()`.
- **`combined.Findings` is capped** at `maxCombinedFindings`, with the
  truncation written into `combined.Warnings` naming the row count, the rule the
  kept rows were chosen by, and where the omitted rows still live. The counts
  stay authoritative. The cap is as much for the file's *consumers*: notify
  reads `combined-evidence.json` back through the same ceiling to render the PR
  comment, so an unbounded list only moves the failure one module downstream.
- **The list is written in one total order, and the cap takes its head.**
  `compareFindings` (`findingorder.go`): severity first, then the *class of the
  producing module* — security, risk, intent, an unknown module, then quality —
  then tool, rule, path, line, message. The class is tagged in `mergeFindings`
  from `envelope.moduleName`, never from a tool-name table, and
  `TestFindingClassCoversEveryModule` holds `findingClassOf` to the modules the
  tree declares. Severity alone can keep whitespace rows while dropping SAST
  findings at the same severity; relying on parts order would decide which.
  notify's 25-row table is the head of this same list and does not re-sort.
- **An input envelope still cannot exceed the cap.** A producer inlines its
  `evidence.json` into a File ID, so it hits its own output limit at roughly
  96 MiB of content and `Wrap` cannot read more than 128 MiB of one. The read
  error is wrapped to say so, because the engine's bare byte count is identical
  to the too-large-return case.

`parts/` holds envelopes verbatim, so a bundle can approach twice the size of
its largest envelope. That is deliberate: an audit bundle's product is fidelity,
and the alternative — stripping payloads that "are merged anyway" — silently
drops `genericReport`, which nothing else carries.

## Constraints

- `schema.go` is a verbatim copy of `src/internal/evidence/schema.go` — sync with `make sync-schema`.
- No dependencies on other Dagger modules (no `dagger.json` module deps).

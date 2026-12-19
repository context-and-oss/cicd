# Concern files carry their own findings

## Goal

A reader handed one run's evidence must be able to answer "what did SAST find
in this run?" from one small file, and tell from the same file whether the
answer is complete and which run it came from. Before this change no file
answered it. `concerns/sast.json` restated the counts and pointed at a part
file. On a measured run of this repository's own pipeline that part was 1.7 MB,
and its SARIF held twenty-seven results, thirteen of them suppressed, under a
concern file reporting fourteen, so following the pointer gave the wrong count.
The flat list in `combined-evidence.json` held the right rows but is shared by
every concern under one cap, so a run with thousands of formatter rows can cut
the SAST rows out of the only list that has them.

This is the third of several changes toward a machine-readable evidence
interface beside the full CI archive. It relies on the previous one, which made
every finding name its concern. Typed omissions and a separate small artifact
are later changes and are not made here.

## Decision this reverses

[`index-the-evidence-by-concern.md`](index-the-evidence-by-concern.md) chose
pointers over copies: concern files named the part their evidence lived in and
never carried findings, because a copy doubles the largest documents and can
disagree with the original. This change supersedes that choice, because the
pointer did not answer the question a concern file exists for. Both risks are
closed differently instead of avoided:

- **Disagreement.** The per-concern lists are not a second derivation. They are
  a partition of the one merged list `combined-evidence.json` is cut from,
  taken before that file's cap and kept in its order, so a finding is in
  exactly one concern file. `TestConcernFindingsPartitionTheMergedList` holds
  it.
- **Size.** Each concern file has its own cap of 1,000 findings, and says in
  fields when it was reached.

## Change locations and reason

- `src/cross-cutting/evidence/concernrecords.go` (new) — `concernRecords` turns
  the concern summaries into the files a reader receives. Each file and the
  index carry `schemaVersion` (`concerns/1.0`, versioned apart from the
  envelope because these files are not envelopes), `repo`, and `run` when the
  caller stated one. Each concern file adds `findings`, that concern's share of
  the merged list, and `listing`, which says how many were listed, how many
  were available before the cap, how many the cap removed, and, only when it
  removed some, the rule the kept rows were chosen by. `sbom.json` names
  `sbom.cdx.json` in `report` when the bundle has one. The verdict fields keep
  their names and positions, so a reader of the old shape still finds them.
- A finding that names no concern goes to `unclassified.json`. So does one
  naming a concern no row in the run answers, because a file for that concern
  would claim it was checked; it keeps its concern field. Today's producers
  declare a finding's concern only beside a row declaring the same one, so the
  second case is not reachable from them. It is handled so that a future
  producer that breaks the pairing loses no finding.
- `src/cross-cutting/evidence/wrap.go` — keeps the merged list before
  `capFindings` and hands it to `concernRecords`.
- `src/cross-cutting/evidence/concerns.go`, `bundle.go`, `wrap.go` and
  `CLAUDE.md` — the comments and the module guide that described concerns/ as
  pointers only now describe what it holds.
- `scripts/smoke/commit-shapes.sh` — asserts on real pipeline output that the
  concern files together list every finding the combined envelope lists.

## Bounded change

- `combined-evidence.json`, `findings.sarif`, `parts/` and every verdict, count
  and gate are unchanged. The evidence schema stays 1.9.0; only files under
  `concerns/` change.
- `findingsCount` stays authoritative. `listing.available` can be lower when a
  tool reports a count without a payload the aggregator can read row by row.
- The combined envelope's `concerns` block still carries counts and no rows.

## Invariants

- Every finding in the merged list is in exactly one concern file, in the
  merged order.
- A cut list says so in fields and names its rule; an uncut list has no rule.
- `findings` is an empty array, never absent, in a file that listed none.
- A file is written only for a concern some row answered.

## Evidence and checks

- `src/cross-cutting/evidence/concernrecords_test.go`: the partition, the
  per-concern cap leaving other concerns whole, run identity on every file and
  none when unstated, the encoded shape, the stray finding, and inputs left
  unchanged. Breaking the routing or the order on purpose fails them.
- The precommit composite and the commit shape smokes over the fixtures: the
  concern files' findings add up to the combined list.

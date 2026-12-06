# Say which findings are security findings

## Goal

An agent asked for one run's security issues must be able to select them
finding by finding, and know who said each one is a security issue. A concern
does not answer that: it names the kind of tool that produced a finding, not
what the finding is. On a measured run of this repository's own pipeline, all
fourteen SAST findings were a zizmor workflow-hygiene audit, and cicd's IaC
policies file a container running as root and a missing resource tag under the
same domain label. `Finding.category` existed for this and only Opengrep filled
it.

It also closes a gap the concern files left: the index said a concern was
CLEAN with zero findings and did not say that sixty were accepted. Only the
concern file did.

## Owner decisions

- zizmor's own word is taken. It tags every audit `security`, including hygiene
  audits, and a reader who wants those set aside filters on severity. cicd
  keeps no table of its own over zizmor's audits.
- Opengrep's rule metadata decides for Opengrep; no custom rules are in use
  beyond cicd's own, which all state `security`.

## Change locations and reason

- `src/internal/evidence/schema.go`, `schema.json` and every synced copy —
  schema 1.11.0. `classificationSource` gains `producer`: cicd states the
  category from what the leg is, for a tool whose every finding is of one kind.
  `scanner-metadata` stays the rule's own statement. `ConcernRollup` gains
  `omitted`, so the combined envelope's concerns block and the concern index
  carry the omission totals. `src/risk/schema.go` is moved by hand.
- `src/security/sarifclassify.go` (new) — `classifySARIF` writes a category
  and its source into each SARIF result's `cicdFindingMetadata`, the property
  the aggregator already reads, unless the result already states one. It
  re-encodes only the results, their property bags and the metadata object.
  The analyzers are classified by their rule category (`byRuleCategory`),
  zizmor by its rule tags (`byRuleTags`), and the secrets scanners and the
  taint scan as `security` from `producer` (`allSecurity`). The source,
  archive and image scans and the taint scan apply it.
- `src/security/trivyreport.go`, `zapreport.go` — vulnerability and DAST rows
  state `security` from `producer` on the row.
- `src/risk/policy/infra/*.rego` — each of cicd's 27 infrastructure policy
  findings states a `classification` beside its domain `category`. Two are
  `maintainability`: PIPE-101, a pipeline without a trigger configuration, and
  the required-tag policy. The other 25 are `security`: they weaken
  confidentiality, integrity, access control or change control. That includes
  DOCKER-002, an unpinned base image, as a supply-chain integrity issue, and
  PIPE-102, a deployment job with no environment, since approval gates cannot
  be enforced without one. `src/risk/main.go`, `policy_decisions.go`,
  `validatereport.go` and `sarif.go` carry the classification from conftest's
  metadata to the SARIF result, where it is the policy's own statement.
  `TestEveryInfraPolicyStatesItsClassification` fails for a policy that states
  none.
- `src/cross-cutting/evidence/findingmetadata.go` accepts a category from
  either named source and refuses one with no source. `concerns.go` puts
  `omitted` on the rollup. Concern files move to `concerns/1.2`.
- `docs/reference/findings-by-concern.md` gains "Only the security findings"
  with the commands; the security and risk READMEs and the evidence module
  guide describe the fields.

## Bounded change

- No verdict, severity, count or gate changes. Category is descriptive.
- Licence and lint findings are not classified, and the AI risk-review
  policies under `src/risk/policy/findings/` raise no finding objects to
  classify.
- A category the scanner states on a result is never overwritten.

## Invariants

- Every category travels with the source that decided it.
- An unclassified finding is listed and counted as before.
- Classification never costs a document: what cannot be classified is returned
  as it arrived.

## Evidence and checks

- `src/security/sarifclassify_test.go`, `src/risk/classification_test.go`,
  `src/cross-cutting/evidence` `TestACategoryIsTakenOnlyWithANamedSource` and
  `TestTheIndexSaysWhatAConcernLeftOut`, the schema gate, and
  `make policy-test`.
- conftest v0.58.0 passes a policy's `classification` through in its output
  metadata, checked on a Dockerfile that runs as root.

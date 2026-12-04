# Export bounded npm dependency observations

A downstream reviewer needs the observed npm pin and advisory identity even
when unrelated findings fill the combined report. Package a bounded record
from the same source envelope because a truncated table or scanner prose
cannot establish which dependency version the scanner saw.

## Acceptance

- A supported source produces one compact record bound to the reporting
  repository, branch and commit, without another scan.
- Source ambiguity, missing accounting and omitted or accepted rows must not
  produce an observed-empty record. An observed-empty record speaks only to
  the named lockfile scope and never verifies a fix.
- Keep the original source parts and existing verdict available. The compact
  record is an observation, not an instruction to update a dependency.

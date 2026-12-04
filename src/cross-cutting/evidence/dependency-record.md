# Compact dependency source record

`Wrap` can add `dependency-record.json` to its audit directory without running
another scan. It projects bounded fields from the same `security-source`
envelope that supplied the explicit Trivy SCA findings and typed npm
observations. It does not derive evidence from `combined-evidence.json`, whose
row cap and other concerns are unrelated to this projection. The existing
combined report, source parts, companion report and gate retain their meanings.

## Contract: `dependency-record/1.0`

- The JSON file is at most 64 KiB. It binds a repository URL, branch and full
  commit SHA. It supports a single repository-scoped `security-source` part and
  one typed root npm `package-lock.json` observation scope.
- `observed-findings` carries a `source` with tool/scope/concern, source outcome
  and counts, lockfile, resolved package count, observation counts, and
  bounded finding rows. Each row has an npm name, stable three-part installed
  version, advisory ID and severity. It joins a unique explicit Trivy SCA
  finding by advisory and root lockfile, at line zero (not a line-specific
  finding). Source counts apply to the scanner invocation, not only npm.
- `observed-empty` carries the same source accounting with an empty finding
  array. It means **no rows observed in this lockfile scope**, not a clean run,
  completeness across settings/ecosystems, or removal of a prior finding.
- `review-required` and `unsupported` carry a fixed reason code and no source
  or findings. Invalid checkout or absence of a candidate source produces
  no record. Absence is not a clean scan. Refuse missing accounting,
  warnings (including known scope/acceptance uncertainty), failed/partial
  dependency execution, unsupported/ambiguous row identity, local acceptance
  and omitted rows. The original source part is limited to 4 MiB for this
  projection; that cap does not affect the existing full archive.
- `originalPart` and `originalPartSha256` are trace references to the original
  full-bundle member and exact bytes. This record is the evidence bytes for the
  compact lane; the digest pointer does not prove custody on its own. No raw
  scanner report, SARIF, SBOM, log, message, fix hint, suppression reason, or
  unrelated finding is copied. The selected package names and installed
  versions are still repository evidence, not public data.

The producer adds no upload step, provider reader or advisory lookup. Existing
callers that archive the entire audit directory will also archive this file
when present. A caller opting to retain it separately must check the intended
readers and retention, bind the exact bytes to the same run/workflow/commit
and preserve the existing evidence and verdict. If the compact artifact has
a shorter retention policy, exclude the standalone file from the full
archive to avoid retaining a second copy. A consumer must independently verify provider
custody, the reporting lockfile and relevant advisory/release facts. An
observation supplies no action authority and is not proof of a fix.

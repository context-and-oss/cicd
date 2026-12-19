# Update the network dependency in every Dagger module

The precommit report on main flagged two HIGH advisories against
`golang.org/x/net v0.62.0`. Both appear in every Dagger module because the
modules resolve dependencies independently. A passing consumer rehearsal
does not exercise the dependency gate on the release repository.

Raise x/net to v0.64.0 across the module inventory, including
`src/build/go.mod`, `src/security/go.mod` and `src/composites/commit/go.mod`.
That release requires x/text v0.44.0, so update its indirect requirement and
the corresponding Go checksums in each module as well. Keep the Go directives,
compatibility replacements, test fixtures and scanner policy unchanged.

Verify each module with the workspace disabled, check the selected versions
after Dagger regenerates its SDK, and run the module unit suites. Inspect the
precommit evidence for the updated modules and confirm that the original
findings for CVE-2026-97044 and CVE-2026-97047 have cleared.

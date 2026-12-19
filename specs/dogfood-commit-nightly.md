# Dogfood Commit nightly

Run Commit from the default branch every night because the fixture runs prove the
artifact shapes but never audit this repository with Commit. Use the no-artifact
shape instead of building a container we do not ship, and keep precommit on its
existing cadence so the nightly audit does not add a second gate to PRs.

The nightly audit shares the precommit severity threshold, Go scope and
vulnerability acceptances. It publishes the evidence before checking the
verdict. A failed gate or missing verdict fails the nightly run, not the PR or
release checks. Manual dispatch lets a maintainer check the workflow without
waiting for the next scheduled run.

Run the checked-in installer script directly because the nightly audit already
checks out the workflow commit. The installer action calls the same script and
keeps the existing download and version checks. This avoids disagreement
between tools about the pinning of same-repository action references.

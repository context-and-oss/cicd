# Exercise the release commit before publishing it

Loading the modules proves their entry points resolve. A consumer can still
fail when it invokes a module with its build commands, reads the evidence or
checks the packaged artifact. Waiting for reports after publication leaves
the first consumer to find those regressions.

Both `.github/workflows/cd.yml` and `.github/workflows/release.yml` reach
the guard after pin delivery. The manual path may have waited for a merge,
so the workflow event can identify an earlier commit. The guard reads HEAD
there and supplies that exact SHA to every consumer. Consumers exercise the
commit module directly because a reusable workflow at the new tag cannot be
called until that tag exists. Scheduled tag checks and upgrade pull requests
continue to cover publication and the workflow interface.

`scripts/consumer_guard.py` dispatches all three scenarios before waiting.
Concurrent releases and scheduled checks can overlap. Selecting the newest
run would let one candidate inherit another's results. Each dispatch must
return a run ID, the first attempt must identify the requested candidate,
and each expected exercise job must finish successfully. A skipped matrix
can have a successful workflow conclusion.

During rehearsal a run failed the identity check while active, then passed
it on the same run ID after completion. The guard keeps polling that ID
until the run finishes or the deadline expires. It verifies the complete
identity before reading any jobs, so an incorrect final SHA still fails.

The release summary uses fixed scenario names. A dedicated installation
limits dispatch to the configured private repositories. Advisory rollout
makes missing evidence visible while we measure run times and failures.
Required mode refuses to tag on any missing or unsuccessful verdict.
`scripts/ci/tag-candidate.sh` checks the local and remote tips again because
main can advance while those jobs run. Only the captured SHA can be tagged.

# Adoption and evidence handoff

The first check in `README.md` and the exercise in
`docs/tutorials/getting-started.md` show how to read an export because a
completed command can still describe a failed check. The setup guides keep
the application and module checkouts separate and ask adopters to demonstrate
that a failing check actually blocks a merge before retiring existing checks.

The tutorial checks out the same release as the module examples because an
older fixture can make a correct command produce a different result. The
release script and the pin check share the tutorial clone pattern. It matches
the exact repository URL on the command line so a neighbouring example keeps
its own version.

The v7 upgrade notes distinguish the shipped defaults from the settings
in copied callers. Link to the versioned changelog so a later release
cannot move the instructions to a different set of changes.

The navigation check in `scripts/repo_surface.py` starts at the front page.
Valid links between isolated pages still leave a reader without a way in.

The commit and precommit jobs pass a fresh export path to downstream steps
only when the producer succeeds. This preserves evidence of failed checks
while preventing a previous verdict from grading a new change. The local
runner in `templates/local/scripts/cicd-prepush` invalidates only its verdict
because a user may keep unrelated files in that directory. The cases in
`scripts/tests/test_evidence_gates.py` check the shipping shell fragments,
including multiple JSON values, a string in place of a boolean and a failed
export that left a readable file. Advisory mode may accept a valid negative
verdict but still requires a readable result.

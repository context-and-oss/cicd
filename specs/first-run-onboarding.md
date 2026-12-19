# Follow one sample from a check to a pipeline

The first run uses the same Go sample throughout because a reader needs to
distinguish a passing test from a passing pipeline. Raising the coverage
threshold isolates a policy failure. Running the pull request composite
then shows why a dependency can block a change even when its tests pass.

The README and documentation index lead to the walkthrough and to separate
guides for adding a single check or adopting a workflow. Readers can compare
their local results with the expected verdicts before changing CI.

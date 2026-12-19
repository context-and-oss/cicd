package main

import (
	"fmt"
	"strings"
)

// ciRunIdentity builds the combined envelope's run block from what Wrap's caller
// stated: the run's URL, its id, its attempt and — on a pull request run — the
// head commit.
//
// repo.commitSha is the commit that was scanned. On a pull_request event that
// is a merge commit the CI system synthesised, which appears nowhere in the
// pull request's history, so without this block a reader holding only
// combined-evidence.json can neither find the run that wrote it nor tell which
// head it judged. The block is an addition: commitSha keeps its meaning.
//
// Nothing here is derived. A value the caller did not state is left out,
// never written as "" or 0, and when the caller stated nothing at all the
// result is nil — so the encoded document has no run property rather than an
// empty object that reads as "this run had no identity". An attempt below
// zero is refused rather than dropped: it is a caller bug, and silently
// discarding it would make a malformed invocation look like one that never
// passed the flag.
//
// Untagged on purpose: wrap.go carries the Dagger build tag, so logic left
// there is unreachable from the unit suite.
func ciRunIdentity(url, id string, attempt int, headSha string) (*RunIdentity, error) {
	if attempt < 0 {
		return nil, fmt.Errorf("run-attempt must be a positive attempt number, got %d", attempt)
	}
	run := RunIdentity{
		URL:     strings.TrimSpace(url),
		ID:      strings.TrimSpace(id),
		Attempt: attempt,
		HeadSHA: strings.TrimSpace(headSha),
	}
	if run == (RunIdentity{}) {
		return nil, nil
	}
	return &run, nil
}

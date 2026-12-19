package main

import "encoding/json"

// The SARIF document a fused scan puts in its envelope, with every run
// declared under the concern it answers.
//
// Untagged on purpose. The envelopes are assembled in main.go and archive.go,
// which carry the Dagger build tag, so a declaration made inline there is one
// no unit test can reach — and a run that silently lost its declaration looks
// exactly like a tool nobody has converted yet.

// sourceScanSARIF merges the source scan's four SARIF producers into the one
// document its envelope ships.
//
// This is the last point at which it is known which document came from which
// tool. After the merge a run is a driver name ("Opengrep", "gitleaks"), the
// rows beside it are named by cicd ("opengrep", "gitleaks"), and the envelope
// declares no concern of its own because it answers several. So each tool's
// runs are declared here with the concern its row carries, and the aggregator
// files every result by the run it sits in rather than by a guess at the name.
//
// Secrets are counted HIGH by bySeverityFromFindings; the same level is
// stamped into the secrets scanner's results so the detail rows agree with the
// counts. Roslyn's and zizmor's runs are already graded by cicd's own table.
//
// A nil document stays nil and is skipped by the merge: a tool with nothing to
// say contributes no run, declared or otherwise.
func sourceScanSARIF(sast, roslyn, zizmor, secrets json.RawMessage) json.RawMessage {
	// Opengrep's results carry their rules' own category already
	// (semgrep_metadata.py). The analyzers state theirs as a rule category
	// and zizmor as rule tags; see sarifclassify.go.
	return mergeSARIF(
		stampSARIFConcern(sast, ConcernSAST),
		stampSARIFConcern(classifySARIF(roslyn, byRuleCategory), ConcernSAST),
		stampSARIFConcern(classifySARIF(zizmor, byRuleTags), ConcernSAST),
		secretsScanSARIF(secrets, "error"),
	)
}

// secretsScanSARIF is a secrets scanner's document, declared as answering the
// secrets concern.
//
// level, when not empty, is stamped onto every result first (stampSARIFLevel):
// Gitleaks sets none, and cicd counts its findings HIGH. The image scan passes
// "" because its scanner's document is built by cicd with levels already on
// it.
func secretsScanSARIF(raw json.RawMessage, level string) json.RawMessage {
	if level != "" {
		raw = stampSARIFLevel(raw, level)
	}
	// Every finding is a committed credential: a security finding by what
	// the scan is.
	return stampSARIFConcern(classifySARIF(raw, allSecurity), ConcernSecrets)
}

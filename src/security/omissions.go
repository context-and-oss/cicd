package main

import "encoding/json"

// What a scanner found and left out of its count, as numbers on its row.
//
// Every omission here is already disclosed in a warning, with the detail of
// which finding and why. The warning is prose, though, and a reader holding
// a row that says zero findings could not tell, without reading it, whether
// the scanner found nothing or found things the repository or the caller had
// set aside. These are the same facts as counts, typed by who decided:
//
//   - suppressed: the scanned repository, by an inline comment or the tool's
//     own ignore or configuration file;
//   - accepted: the pipeline's caller, by an acceptance passed to cicd.
//
// Untagged, so the unit suite reaches it.

// omissions returns a row's omission list, leaving out the reasons with
// nothing to report so a row that omitted nothing carries no list at all.
func omissions(suppressed, accepted int) []Omission {
	var out []Omission
	if suppressed > 0 {
		out = append(out, Omission{Reason: OmissionSuppressed, Count: suppressed})
	}
	if accepted > 0 {
		out = append(out, Omission{Reason: OmissionAccepted, Count: accepted})
	}
	return out
}

// sarifSuppressedCount is how many results in a SARIF document carry an
// accepted suppression.
//
// Each scanner that suppresses keeps the suppressed results in its own
// document, marked rather than removed: Opengrep and the Roslyn analyzers
// for an inline suppression, and cicd itself for the findings Gitleaks and
// zizmor left out, which it attaches back so an auditor can inspect them. So
// one count over the scanner's document answers for all of them, and it is
// the same count the warning beside it states.
//
// A document that does not parse counts nothing. The scanner's error, if it
// has one, is on the row already.
func sarifSuppressedCount(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var doc sarifDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0
	}
	count := 0
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			if sarifResultIsSuppressed(r) {
				count++
			}
		}
	}
	return count
}

// sarifOmissions is the omission list for a scanner whose omissions are the
// suppressed results in its own SARIF document.
func sarifOmissions(raw json.RawMessage) []Omission {
	return omissions(sarifSuppressedCount(raw), 0)
}

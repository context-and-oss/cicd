package main

import "encoding/json"

// Which concern a finding belongs to, and where that answer is allowed to
// come from.
//
// A finding is filed under the concern its PRODUCER declared, never under one
// this module worked out from a tool name. The source rows already hold that
// line (see Concern in schema.go); a finding has to hold it too, because the
// two cannot be joined afterwards. A row is named by the producer ("opengrep",
// "trivy") and a finding by whatever its report format calls the tool
// ("Opengrep", a SARIF driver name), and one tool name answers two concerns:
// Trivy scans dependencies and writes the inventory. A reader asking "which of
// these findings are SAST?" had no reliable answer.
//
// A producer can say it in three places, read here in this order:
//
//  1. On the finding itself: a row it states in Envelope.Findings, or the
//     per-result metadata applyFindingMetadata reads.
//  2. On the SARIF run the finding came from (runConcern). One declaration
//     covers every result of the run, which is how a module fusing several
//     tools under one envelope says which run answers which question.
//  3. On the envelope (inheritConcern), for a module whose whole envelope
//     answers exactly one concern.
//
// A finding none of them covers stays without a concern. It is still listed
// and still counted; it is unclassified, which a reader can see and a producer
// can fix. Guessing would move it into a section where nobody looks for the
// mistake.

// knownConcern reports whether c is a concern this version files rows under.
//
// concernOrder is the one list, so a concern added there is accepted here in
// the same change. An unrecognised value is treated as no declaration rather
// than passed through: the index has no file to put it in, and a finding
// carrying a concern no index names would be invisible to a reader who walks
// the index.
func knownConcern(c Concern) bool {
	for _, known := range concernOrder {
		if c == known {
			return true
		}
	}
	return false
}

// runConcern is the concern a producer declared for a whole SARIF run, in the
// run's property bag as `cicdConcern`. Empty when the producer declared none
// or named a concern this version does not know.
//
// The property bag is SARIF's own extension point (2.1.0 §3.8), so the
// declaration survives into findings.sarif and does not disturb any reader
// that ignores it.
//
// It takes the bag undecoded and reads it apart from the run. A declaration of
// the wrong shape — a number, an object, a bag that is not an object — is no
// declaration, and it must cost nothing else: decoded as part of the run, one
// malformed property would fail the whole document and take every finding in
// it out of the detail list.
func runConcern(properties json.RawMessage) Concern {
	var bag struct {
		Concern json.RawMessage `json:"cicdConcern"`
	}
	if json.Unmarshal(properties, &bag) != nil {
		return ""
	}
	var declared Concern
	if json.Unmarshal(bag.Concern, &declared) != nil || !knownConcern(declared) {
		return ""
	}
	return declared
}

// inheritConcern gives a finding the concern its envelope declared, when the
// finding names none of its own.
//
// Envelope.Concern is set only by a module whose work falls under exactly one
// concern; a module fusing several states it per tool in Sources and leaves
// the envelope's empty, precisely so that nothing can be filed under whichever
// concern was written first. That makes this an inheritance of the producer's
// own declaration and not a guess: a fused envelope gives its findings nothing
// here, and they stay unclassified until its producer says which run is which.
func inheritConcern(f Finding, e *envelope) Finding {
	if f.Concern == "" && knownConcern(e.Concern) {
		f.Concern = e.Concern
	}
	return f
}

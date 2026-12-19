package main

import "encoding/json"

// sarifConcernProperty is the key, in a SARIF run's property bag, under which
// a run says which concern its results answer. The aggregator reads it when it
// files each finding (src/cross-cutting/evidence/findingconcern.go).
const sarifConcernProperty = "cicdConcern"

// stampSARIFConcern declares, on every run of a SARIF document, the concern
// that run's results answer.
//
// A module that fuses several tools under one envelope states its concerns per
// tool in Sources and leaves the envelope's own empty, so that nothing is
// filed under whichever concern happened to be written first. That leaves the
// findings themselves with no declaration at all: the aggregator sees a row
// called "opengrep" and a SARIF run whose driver calls itself "Opengrep", and
// matching the two by name is the lookup table this repository refuses to
// keep. The module knows which document came from which tool at the moment it
// merges them, so it says so here, once per run, and every result of the run
// is filed by that.
//
// The declaration goes in the run's property bag, SARIF's own extension point
// (2.1.0 §3.8), so it travels into findings.sarif and costs a reader that
// ignores it nothing.
//
// Only the run objects are re-encoded, and only at their top level. Every
// nested value — the rule catalogue, the results — is carried through
// undecoded, so a number keeps the digits the tool wrote instead of taking a
// trip through float64. What can change is spelling that means the same thing:
// insignificant whitespace, the order of a run's own keys, and `<`, `>` and
// `&` inside strings, which encoding/json writes as escapes. A property bag
// that already declares a concern keeps it; that is the producer of the
// document being more specific than its caller.
//
// Same tolerance contract as the other SARIF stamps: an empty concern, an
// empty document, or anything that does not parse returns the original bytes
// untouched. A declaration must never cost a finding. A run whose
// `properties` is present but is not an object is left as it is, undeclared,
// rather than overwritten.
func stampSARIFConcern(raw json.RawMessage, concern Concern) json.RawMessage {
	if len(raw) == 0 || concern == "" {
		return raw
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw
	}
	var runs []json.RawMessage
	if err := json.Unmarshal(doc["runs"], &runs); err != nil || len(runs) == 0 {
		return raw
	}
	declared, err := json.Marshal(concern)
	if err != nil {
		return raw
	}
	for i, r := range runs {
		var run map[string]json.RawMessage
		if err := json.Unmarshal(r, &run); err != nil || run == nil {
			continue
		}
		bag := map[string]json.RawMessage{}
		if existing, ok := run["properties"]; ok {
			if err := json.Unmarshal(existing, &bag); err != nil || bag == nil {
				continue
			}
		}
		if _, ok := bag[sarifConcernProperty]; ok {
			continue
		}
		bag[sarifConcernProperty] = declared
		encodedBag, err := json.Marshal(bag)
		if err != nil {
			continue
		}
		run["properties"] = encodedBag
		encodedRun, err := json.Marshal(run)
		if err != nil {
			continue
		}
		runs[i] = encodedRun
	}
	encodedRuns, err := json.Marshal(runs)
	if err != nil {
		return raw
	}
	doc["runs"] = encodedRuns
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

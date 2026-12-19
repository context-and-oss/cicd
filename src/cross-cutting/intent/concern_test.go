package main

import (
	"encoding/json"
	"testing"
	"time"
)

// TestIntentGateDeclaresItsConcern: every envelope the intent gate builds —
// a required check, a not-required check, and a check that could not complete
// — declares the intent concern, so the aggregator files it under intent
// rather than unclassified.
func TestIntentGateDeclaresItsConcern(t *testing.T) {
	findings := []IntentFinding{{Rule: "missing-intent", Severity: RuleSeverityError, Message: "no intent artifact"}}
	nonRun := buildEnvelope("abc", "main", "https://example.test/repo", nil, "error", time.Second)
	markNonRun(nonRun, []string{"intent-gate: artifact search failed for specs/*.md: boom"})

	cases := map[string]*envelope{
		"required, clean":    buildEnvelope("abc", "main", "https://example.test/repo", nil, "error", time.Second),
		"required, findings": buildEnvelope("abc", "main", "https://example.test/repo", findings, "error", time.Second),
		"not required":       buildNotRequiredEnvelope("abc", "main", "https://example.test/repo", "error", time.Second),
		"could not complete": nonRun,
	}
	for name, env := range cases {
		if env.Concern != ConcernIntent {
			t.Errorf("%s: concern = %q, want %q", name, env.Concern, ConcernIntent)
		}
		data, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var wire struct {
			Concern string `json:"concern"`
		}
		if err := json.Unmarshal(data, &wire); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if wire.Concern != "intent" {
			t.Errorf("%s: encoded concern = %q, want \"intent\"", name, wire.Concern)
		}
	}
	if nonRun.Outcome != OutcomeError {
		t.Errorf("could not complete: outcome = %q, want ERROR", nonRun.Outcome)
	}
}

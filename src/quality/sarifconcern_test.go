package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func runProperties(t *testing.T, doc json.RawMessage) []map[string]any {
	t.Helper()
	var parsed struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatalf("stamped document does not parse: %v\n%s", err, doc)
	}
	out := make([]map[string]any, 0, len(parsed.Runs))
	for _, r := range parsed.Runs {
		out = append(out, r.Properties)
	}
	return out
}

// TestStampSARIFConcernDeclaresEveryRun: one tool can ship several runs, and
// each of them answers the same question.
func TestStampSARIFConcernDeclaresEveryRun(t *testing.T) {
	doc := json.RawMessage(`{"version":"2.1.0","runs":[
	  {"tool":{"driver":{"name":"Opengrep"}},"results":[]},
	  {"tool":{"driver":{"name":"Opengrep"}},"automationDetails":{"id":"inline"},"results":[]}]}`)
	props := runProperties(t, stampSARIFConcern(doc, ConcernSAST))
	if len(props) != 2 {
		t.Fatalf("got %d runs, want 2", len(props))
	}
	for i, p := range props {
		if p[sarifConcernProperty] != "sast" {
			t.Errorf("run %d declares %v, want sast", i, p[sarifConcernProperty])
		}
	}
}

// TestStampSARIFConcernKeepsWhatTheRunAlreadySays: other properties stay, and
// a concern the document's own producer declared is not overwritten by its
// caller.
func TestStampSARIFConcernKeepsWhatTheRunAlreadySays(t *testing.T) {
	doc := json.RawMessage(`{"runs":[
	  {"tool":{"driver":{"name":"a"}},"properties":{"tags":["x"]},"results":[]},
	  {"tool":{"driver":{"name":"b"}},"properties":{"cicdConcern":"iac"},"results":[]}]}`)
	props := runProperties(t, stampSARIFConcern(doc, ConcernSAST))
	if props[0][sarifConcernProperty] != "sast" || props[0]["tags"] == nil {
		t.Errorf("run 0 properties = %v, want sast beside its tags", props[0])
	}
	if props[1][sarifConcernProperty] != "iac" {
		t.Errorf("run 1 declares %v, want its own iac kept", props[1][sarifConcernProperty])
	}
}

// TestStampSARIFConcernCarriesNestedValuesThrough: only the run's top level is
// re-encoded. A number the tool wrote survives digit for digit — decoded into
// a float64 the first would lose its trailing zero and the second its low
// digits — and so does everything else inside a result. A literal `<` comes
// back as its escape, which is the same string.
func TestStampSARIFConcernCarriesNestedValuesThrough(t *testing.T) {
	result := `{"ruleId":"r","rank":1.50,"big":12345678901234567890,"message":{"text":"a\u003cb"}}`
	doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"x"}},"results":[` + result + `]}]}`)
	out := string(stampSARIFConcern(doc, ConcernSecrets))
	if !strings.Contains(out, result) {
		t.Fatalf("a nested value was re-encoded:\n%s", out)
	}

	literal := json.RawMessage(`{"runs":[{"results":[{"message":{"text":"a<b"}}]}]}`)
	var back struct {
		Runs []struct {
			Results []struct {
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(stampSARIFConcern(literal, ConcernSecrets), &back); err != nil {
		t.Fatal(err)
	}
	if got := back.Runs[0].Results[0].Message.Text; got != "a<b" {
		t.Errorf("message text = %q, want a<b", got)
	}
}

// TestStampSARIFConcernNeverCostsADocument: the tolerance contract. Whatever
// cannot be stamped is returned exactly as it arrived.
func TestStampSARIFConcernNeverCostsADocument(t *testing.T) {
	for name, in := range map[string]string{
		"empty":              ``,
		"not json":           `{"runs":`,
		"no runs":            `{"version":"2.1.0"}`,
		"null runs":          `{"runs":null}`,
		"empty runs":         `{"runs":[]}`,
		"runs not an array":  `{"runs":{}}`,
		"top level an array": `[]`,
	} {
		if got := string(stampSARIFConcern(json.RawMessage(in), ConcernSAST)); got != in {
			t.Errorf("%s: %q became %q", name, in, got)
		}
	}
	doc := `{"runs":[{"results":[]}]}`
	if got := string(stampSARIFConcern(json.RawMessage(doc), "")); got != doc {
		t.Errorf("an empty concern changed the document: %q", got)
	}
}

// TestStampSARIFConcernSkipsARunItCannotDeclare: a run that is not an object,
// or whose property bag is not one, is left undeclared and intact, and the
// runs beside it are still stamped.
func TestStampSARIFConcernSkipsARunItCannotDeclare(t *testing.T) {
	doc := json.RawMessage(`{"runs":[
	  {"tool":{"driver":{"name":"odd"}},"properties":"not a bag","results":[]},
	  7,
	  {"tool":{"driver":{"name":"fine"}},"results":[]}]}`)
	out := stampSARIFConcern(doc, ConcernSAST)
	var parsed struct {
		Runs []json.RawMessage `json:"runs"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || len(parsed.Runs) != 3 {
		t.Fatalf("runs lost or unparseable: %v\n%s", err, out)
	}
	if !strings.Contains(string(parsed.Runs[0]), `"properties":"not a bag"`) {
		t.Errorf("a property bag that is not an object was overwritten: %s", parsed.Runs[0])
	}
	if string(parsed.Runs[1]) != "7" {
		t.Errorf("a run that is not an object was changed: %s", parsed.Runs[1])
	}
	if !strings.Contains(string(parsed.Runs[2]), `"cicdConcern":"sast"`) {
		t.Errorf("the run beside them was not declared: %s", parsed.Runs[2])
	}
}

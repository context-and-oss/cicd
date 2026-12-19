package main

import (
	"encoding/json"
	"testing"
)

// fusedSARIF is what a module fusing several tools ships: one document, one
// run per tool, each run saying which question it answers.
const fusedSARIF = `{"version":"2.1.0","runs":[
  {"tool":{"driver":{"name":"Opengrep"}},"properties":{"cicdConcern":"sast"},
   "results":[{"ruleId":"go.sql","level":"error","message":{"text":"tainted query"},
     "locations":[{"physicalLocation":{"artifactLocation":{"uri":"db.go"},"region":{"startLine":7}}}]}]},
  {"tool":{"driver":{"name":"gitleaks"}},"properties":{"cicdConcern":"secrets"},
   "results":[{"ruleId":"aws-key","level":"error","message":{"text":"leaked key"},
     "locations":[{"physicalLocation":{"artifactLocation":{"uri":".env"},"region":{"startLine":3}}}]}]}
]}`

func concernByRule(findings []Finding) map[string]Concern {
	out := map[string]Concern{}
	for _, f := range findings {
		out[f.Rule] = f.Concern
	}
	return out
}

// TestARunsDeclaredConcernFilesItsFindings: a fused envelope declares no
// envelope-wide concern, so the only thing that can say which of its findings
// are SAST and which are secrets is the run each came from.
func TestARunsDeclaredConcernFilesItsFindings(t *testing.T) {
	got := concernByRule(mergeFindings([]*envelope{{
		ModuleName:  "security",
		Sources:     []SourceStatus{{Tool: "opengrep", Concern: ConcernSAST}, {Tool: "gitleaks", Concern: ConcernSecrets}},
		SARIFReport: json.RawMessage(fusedSARIF),
	}}))
	if got["go.sql"] != ConcernSAST || got["aws-key"] != ConcernSecrets {
		t.Fatalf("findings filed as %v, want go.sql under sast and aws-key under secrets", got)
	}
}

// TestAResultsOwnConcernWinsOverItsRuns: the run's declaration is a default.
// A result that names its concern itself is the more specific statement.
func TestAResultsOwnConcernWinsOverItsRuns(t *testing.T) {
	doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"Opengrep"}},"properties":{"cicdConcern":"sast"},"results":[
	  {"ruleId":"own","level":"error","message":{"text":"m"},"properties":{"cicdFindingMetadata":{"concern":"iac"}}},
	  {"ruleId":"default","level":"error","message":{"text":"m"}}]}]}`)
	got := concernByRule(sarifFindings(doc))
	if got["own"] != ConcernIaC || got["default"] != ConcernSAST {
		t.Fatalf("got %v, want own under iac and default under sast", got)
	}
}

// TestAnUnknownRunConcernIsNoDeclaration: a concern this version has no index
// file for must not travel on a finding, where a reader walking the index
// would never meet it. The finding is kept and left unclassified.
func TestAnUnknownRunConcernIsNoDeclaration(t *testing.T) {
	for _, bag := range []string{
		`{"cicdConcern":"fuzzing"}`, `{"cicdConcern":""}`, `{"cicdConcern":null}`,
		// The wrong shape is no declaration either, and must not cost the
		// finding: a property that fails to decode is not a reason to lose
		// the run it sits on.
		`{"cicdConcern":7}`, `{"cicdConcern":{"name":"sast"}}`, `{"cicdConcern":["sast"]}`, `"sast"`, `[]`,
	} {
		doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"x"}},"properties":` + bag + `,
		  "results":[{"ruleId":"r","level":"error","message":{"text":"m"}}]}]}`)
		got := sarifFindings(doc)
		if len(got) != 1 || got[0].Concern != "" {
			t.Errorf("properties %s: findings = %+v, want one unclassified finding", bag, got)
		}
	}
}

// TestASingleConcernEnvelopeFilesItsFindings: a module whose envelope answers
// exactly one concern has already said which. Every finding it carries, by
// whichever channel, is filed there.
func TestASingleConcernEnvelopeFilesItsFindings(t *testing.T) {
	intent := json.RawMessage(`{"tool":"intent-gate","findings":[{"rule":"missing-intent","severity":"error","message":"none"}]}`)
	plainSARIF := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"risk-validate"}},
	  "results":[{"ruleId":"policy","level":"error","message":{"text":"m"}}]}]}`)
	got := concernByRule(mergeFindings([]*envelope{
		{ModuleName: "intent", Concern: ConcernIntent, GenericFormat: "intent-gate", GenericReport: intent},
		{ModuleName: "risk", Concern: ConcernIaC, SARIFReport: plainSARIF},
		{ModuleName: "security", Concern: ConcernLicenses, Findings: []Finding{{Severity: SeverityHigh, Tool: "trivy-license", Rule: "license/forbidden", Message: "m"}}},
	}))
	want := map[string]Concern{"missing-intent": ConcernIntent, "policy": ConcernIaC, "license/forbidden": ConcernLicenses}
	for rule, concern := range want {
		if got[rule] != concern {
			t.Errorf("%s filed under %q, want %q", rule, got[rule], concern)
		}
	}
}

// TestAFindingsOwnConcernWinsOverItsEnvelopes: inheritance fills a gap, it
// never overrides what the producer said about the finding itself.
func TestAFindingsOwnConcernWinsOverItsEnvelopes(t *testing.T) {
	got := mergeFindings([]*envelope{{
		ModuleName: "security", Concern: ConcernSAST,
		Findings: []Finding{{Severity: SeverityHigh, Tool: "trivy", Rule: "CVE-1", Message: "m", Concern: ConcernSCA}},
	}})
	if len(got) != 1 || got[0].Concern != ConcernSCA {
		t.Fatalf("got %+v, want the finding's own sca", got)
	}
}

// TestAFusedEnvelopeGivesItsFindingsNothing: an envelope that states its
// concerns per tool has no single concern to hand down. Its findings stay
// unclassified unless their run or the finding itself says otherwise — filing
// them under the first row's concern is the guess this exists to prevent.
func TestAFusedEnvelopeGivesItsFindingsNothing(t *testing.T) {
	undeclared := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"gitleaks"}},
	  "results":[{"ruleId":"aws-key","level":"error","message":{"text":"leaked key"}}]}]}`)
	got := mergeFindings([]*envelope{{
		ModuleName:  "security",
		Sources:     []SourceStatus{{Tool: "opengrep", Concern: ConcernSAST}, {Tool: "gitleaks", Concern: ConcernSecrets}},
		SARIFReport: undeclared,
		Findings:    []Finding{{Severity: SeverityHigh, Tool: "trivy", Rule: "CVE-1", Message: "m"}},
	}})
	if len(got) != 2 {
		t.Fatalf("got %d findings, want both kept: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Concern != "" {
			t.Errorf("%s was filed under %q with nothing declaring it", f.Rule, f.Concern)
		}
	}
}

// TestOneFindingByTwoChannelsIsStillOne: a module may state a finding and also
// ship the payload describing it. Both copies inherit the same concern, so the
// dedupe that kept them one row before keeps them one row now.
func TestOneFindingByTwoChannelsIsStillOne(t *testing.T) {
	doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"risk-validate"}},
	  "results":[{"ruleId":"policy","level":"error","message":{"text":"m"}}]}]}`)
	got := mergeFindings([]*envelope{{
		ModuleName: "risk", Concern: ConcernIaC, SARIFReport: doc,
		Findings: []Finding{{Severity: SeverityHigh, Tool: "risk-validate", Rule: "policy", Message: "m"}},
	}})
	if len(got) != 1 || got[0].Concern != ConcernIaC {
		t.Fatalf("got %+v, want one iac finding", got)
	}
}

// TestTheRunsDeclarationReachesFindingsSarif: findings.sarif is assembled from
// the same runs, and a reader of that file can tell which run answers which
// question without going back to the envelopes.
func TestTheRunsDeclarationReachesFindingsSarif(t *testing.T) {
	doc := mergeSARIF([]*envelope{{ModuleName: "security", SARIFReport: json.RawMessage(fusedSARIF)}})
	if len(doc.Runs) != 2 {
		t.Fatalf("got %d runs, want 2", len(doc.Runs))
	}
	want := []string{"sast", "secrets"}
	for i, raw := range doc.Runs {
		var run struct {
			Properties struct {
				Concern string `json:"cicdConcern"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &run); err != nil {
			t.Fatal(err)
		}
		if run.Properties.Concern != want[i] {
			t.Errorf("run %d declares %q in findings.sarif, want %q", i, run.Properties.Concern, want[i])
		}
	}
}

// TestEveryIndexedConcernIsAccepted: the list a finding's concern is checked
// against is the list the index is written from, so a concern added to one is
// never refused by the other.
func TestEveryIndexedConcernIsAccepted(t *testing.T) {
	for _, c := range concernOrder {
		if !knownConcern(c) {
			t.Errorf("concern %q is indexed but refused on a finding", c)
		}
	}
	if knownConcern("") || knownConcern("unclassified") {
		t.Error("the absence of a concern was accepted as one")
	}
}

// TestACategoryIsTakenOnlyWithANamedSource: a category is accepted when the
// scanner's rule states it or when cicd states it from what the leg is, and
// refused when nobody claims it — a category a reader cannot weigh is a guess.
func TestACategoryIsTakenOnlyWithANamedSource(t *testing.T) {
	doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[
	  {"ruleId":"a","level":"error","message":{"text":"m"},"properties":{"cicdFindingMetadata":{"category":"security","classificationSource":"producer"}}},
	  {"ruleId":"b","level":"error","message":{"text":"m"},"properties":{"cicdFindingMetadata":{"category":"security","classificationSource":"scanner-metadata"}}},
	  {"ruleId":"c","level":"error","message":{"text":"m"},"properties":{"cicdFindingMetadata":{"category":"security","classificationSource":"a-hunch"}}},
	  {"ruleId":"d","level":"error","message":{"text":"m"},"properties":{"cicdFindingMetadata":{"category":"security"}}}]}]}`)
	got := map[string]Finding{}
	for _, f := range sarifFindings(doc) {
		got[f.Rule] = f
	}
	for rule, want := range map[string][2]string{
		"a": {"security", "producer"},
		"b": {"security", "scanner-metadata"},
		"c": {"", ""},
		"d": {"", ""},
	} {
		if f := got[rule]; f.Category != want[0] || f.ClassificationSource != want[1] {
			t.Errorf("%s = %q from %q, want %q from %q", rule, f.Category, f.ClassificationSource, want[0], want[1])
		}
	}
}

// TestTheIndexSaysWhatAConcernLeftOut: the index entry, and the combined
// envelope's concern rollup, carry the concern's omissions, so a reader of
// either sees that a CLEAN concern set findings aside without opening the
// concern file.
func TestTheIndexSaysWhatAConcernLeftOut(t *testing.T) {
	envs := []*envelope{env("security", SourceStatus{ModuleName: "security", Tool: "trivy", Concern: ConcernSCA,
		Passed: true, Outcome: OutcomeClean, Omitted: []Omission{{OmissionAccepted, 60}}})}
	_, idx := buildConcerns(envs, []string{"01-security.json"})
	if len(idx.Concerns) != 1 || len(idx.Concerns[0].Omitted) != 1 || idx.Concerns[0].Omitted[0] != (Omission{OmissionAccepted, 60}) {
		t.Errorf("index entry = %+v, want 60 accepted", idx.Concerns)
	}
	rep := concernReport(envs)
	if len(rep.Answered) != 1 || len(rep.Answered[0].Omitted) != 1 || rep.Answered[0].Omitted[0].Count != 60 {
		t.Errorf("combined rollup = %+v, want 60 accepted", rep.Answered)
	}
}

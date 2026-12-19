package main

import (
	"encoding/json"
	"testing"
)

type declaredRun struct {
	Tool struct {
		Driver struct {
			Name string `json:"name"`
		} `json:"driver"`
	} `json:"tool"`
	Properties map[string]any `json:"properties"`
	Results    []struct {
		Level string `json:"level"`
	} `json:"results"`
}

func declaredRuns(t *testing.T, doc json.RawMessage) []declaredRun {
	t.Helper()
	var parsed struct {
		Runs []declaredRun `json:"runs"`
	}
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatalf("document does not parse: %v\n%s", err, doc)
	}
	return parsed.Runs
}

func oneRun(driver string) json.RawMessage {
	return json.RawMessage(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + driver + `"}},"results":[{"ruleId":"r","message":{"text":"m"}}]}]}`)
}

// TestSourceScanSARIFDeclaresEveryRunsConcern: the source scan's envelope
// answers four concerns and declares none of its own, so each run has to say
// which one it answers. Three tools answer SAST and one answers secrets; a run
// left undeclared would put that tool's findings under no concern at all.
func TestSourceScanSARIFDeclaresEveryRunsConcern(t *testing.T) {
	// Opengrep ships two runs: the tree and the inline-script pass.
	sast := json.RawMessage(`{"version":"2.1.0","runs":[
	  {"tool":{"driver":{"name":"Opengrep"}},"results":[]},
	  {"tool":{"driver":{"name":"Opengrep"}},"automationDetails":{"id":"semgrep-inline-javascript"},"results":[]}]}`)
	runs := declaredRuns(t, sourceScanSARIF(sast, oneRun("roslyn-analyzers"), oneRun("zizmor"), oneRun("gitleaks")))

	want := []struct{ driver, concern string }{
		{"Opengrep", "sast"}, {"Opengrep", "sast"},
		{"roslyn-analyzers", "sast"}, {"zizmor", "sast"}, {"gitleaks", "secrets"},
	}
	if len(runs) != len(want) {
		t.Fatalf("got %d runs, want %d", len(runs), len(want))
	}
	for i, w := range want {
		if runs[i].Tool.Driver.Name != w.driver || runs[i].Properties[sarifConcernProperty] != w.concern {
			t.Errorf("run %d = %s declared %v, want %s declared %s",
				i, runs[i].Tool.Driver.Name, runs[i].Properties[sarifConcernProperty], w.driver, w.concern)
		}
	}
	// The secrets level is still stamped; the declaration did not displace it.
	if got := runs[4].Results[0].Level; got != "error" {
		t.Errorf("secrets result level = %q, want error", got)
	}
	// And no other tool's results were regraded on the way.
	if got := runs[3].Results[0].Level; got != "" {
		t.Errorf("zizmor result level = %q, want it left as the tool wrote it", got)
	}
}

// TestSourceScanSARIFSkipsAToolWithNoDocument: a tool that was not present
// contributes no run. The ones that were are still declared.
func TestSourceScanSARIFSkipsAToolWithNoDocument(t *testing.T) {
	runs := declaredRuns(t, sourceScanSARIF(oneRun("Opengrep"), nil, nil, oneRun("gitleaks")))
	if len(runs) != 2 {
		t.Fatalf("got %d runs, want opengrep's and gitleaks'", len(runs))
	}
	if runs[0].Properties[sarifConcernProperty] != "sast" || runs[1].Properties[sarifConcernProperty] != "secrets" {
		t.Errorf("declared %v and %v, want sast and secrets", runs[0].Properties, runs[1].Properties)
	}
	if got := sourceScanSARIF(nil, nil, nil, nil); got != nil {
		t.Errorf("four absent documents merged into %s, want nil", got)
	}
}

// TestSecretsScanSARIFDeclaresSecrets: the archive and image scans each ship
// one secrets document beside their vulnerability rows.
func TestSecretsScanSARIFDeclaresSecrets(t *testing.T) {
	graded := declaredRuns(t, secretsScanSARIF(oneRun("gitleaks"), "error"))
	if graded[0].Properties[sarifConcernProperty] != "secrets" || graded[0].Results[0].Level != "error" {
		t.Errorf("graded run = %+v, want secrets at level error", graded[0])
	}
	asWritten := declaredRuns(t, secretsScanSARIF(oneRun("trufflehog"), ""))
	if asWritten[0].Properties[sarifConcernProperty] != "secrets" || asWritten[0].Results[0].Level != "" {
		t.Errorf("ungraded run = %+v, want secrets with the level left alone", asWritten[0])
	}
	if got := secretsScanSARIF(nil, "error"); got != nil {
		t.Errorf("an absent document became %s", got)
	}
}

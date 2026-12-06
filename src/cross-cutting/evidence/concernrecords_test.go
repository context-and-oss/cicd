package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// recordsRun is a run answering SAST, SCA, lint and SBOM, with findings for
// three of them and one finding whose producer declared no concern.
func recordsRun() ([]*envelope, []string) {
	security := env("security",
		row("opengrep", ConcernSAST, OutcomeFindings, 2),
		row("trivy", ConcernSCA, OutcomeFindings, 1),
		row("trivy", ConcernSBOM, OutcomeClean, 0),
	)
	security.SARIFReport = json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"Opengrep"}},"properties":{"cicdConcern":"sast"},"results":[
	  {"ruleId":"go.sql","level":"error","message":{"text":"tainted query"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"db.go"},"region":{"startLine":7}}}]},
	  {"ruleId":"go.exec","level":"warning","message":{"text":"command from input"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"run.go"},"region":{"startLine":3}}}]}]}]}`)
	security.Findings = []Finding{{Severity: SeverityCritical, Tool: "trivy", Rule: "CVE-1", Message: "pkg@1.0.0", ArtifactPath: "go.mod", Concern: ConcernSCA}}

	quality := env("quality", row("golangci-lint", ConcernLint, OutcomeFindings, 1))
	quality.SARIFReport = json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"golangci-lint"}},"properties":{"cicdConcern":"lint"},"results":[
	  {"ruleId":"errcheck","level":"warning","message":{"text":"unchecked error"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"main.go"},"region":{"startLine":9}}}]}]}]}`)

	// A producer that declared nothing: its row and its finding are both
	// unclassified.
	legacy := env("legacy", row("old-tool", "", OutcomeFindings, 1))
	legacy.SARIFReport = json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"old-tool"}},"results":[
	  {"ruleId":"x","level":"note","message":{"text":"undeclared"}}]}]}`)

	return []*envelope{security, quality, legacy}, []string{"01-security.json", "02-quality.json", "03-legacy.json"}
}

func records(t *testing.T, envs []*envelope, names []string, findings []Finding, sbom bool) (map[string]concernRecord, concernIndexRecord) {
	t.Helper()
	sums, idx := buildConcerns(envs, names)
	repo := repoContext{RepoURL: "https://example.test/repo", CommitSHA: "abc", Branch: "main"}
	return concernRecords(sums, idx, findings, repo, &RunIdentity{ID: "42", Attempt: 1}, sbom)
}

// TestAConcernFileListsItsOwnFindings: the question a concern file exists to
// answer is "what did this concern find?", and it answers it from the file
// alone — no pointer to follow, no other concern's rows to filter out.
func TestAConcernFileListsItsOwnFindings(t *testing.T) {
	envs, names := recordsRun()
	files, _ := records(t, envs, names, mergeFindings(envs), true)

	rules := func(file string) []string {
		var out []string
		for _, f := range files[file].Findings {
			out = append(out, f.Rule)
		}
		return out
	}
	want := map[string][]string{
		"sast.json":      {"go.sql", "go.exec"},
		"sca.json":       {"CVE-1"},
		"lint.json":      {"errcheck"},
		"sbom.json":      nil,
		unclassifiedFile: {"x"},
	}
	for file, w := range want {
		if got := rules(file); !reflect.DeepEqual(got, w) {
			t.Errorf("%s lists %v, want %v", file, got, w)
		}
		rec := files[file]
		if rec.Listing.Listed != len(w) || rec.Listing.Available != len(w) || rec.Listing.Omitted != 0 || rec.Listing.Rule != "" {
			t.Errorf("%s listing = %+v, want %d of %d and no rule", file, rec.Listing, len(w), len(w))
		}
	}
	// The verdict fields are still there, unchanged by carrying rows.
	if s := files["sast.json"]; s.Concern != ConcernSAST || s.FindingsCount != 2 || s.Outcome != OutcomeFindings || len(s.Tools) != 1 || s.Tools[0].Part != "parts/01-security.json" {
		t.Errorf("sast verdict = %+v", s.concernSummary)
	}
}

// TestConcernFindingsPartitionTheMergedList is the guard that replaces the old
// "pointers, not copies" rule. The per-concern lists are not a second
// derivation that could drift from the first: together they are exactly the
// merged list combined-evidence.json is cut from — every finding in one file,
// none in two, none dropped — and each keeps the merged order.
func TestConcernFindingsPartitionTheMergedList(t *testing.T) {
	envs, names := recordsRun()
	merged := mergeFindings(envs)
	files, idx := records(t, envs, names, merged, true)

	position := map[string]int{}
	for i, f := range merged {
		key := fmt.Sprintf("%+v", f)
		if _, dup := position[key]; dup {
			t.Fatalf("merged list holds a duplicate, so the partition cannot be checked: %s", key)
		}
		position[key] = i
	}
	seen := map[string]string{}
	for _, entry := range idx.Concerns {
		file := strings.TrimPrefix(entry.File, concernsDirName+"/")
		last := -1
		for _, f := range files[file].Findings {
			key := fmt.Sprintf("%+v", f)
			i, ok := position[key]
			if !ok {
				t.Errorf("%s lists a finding that is not in the merged list: %s", file, key)
				continue
			}
			if other, dup := seen[key]; dup {
				t.Errorf("finding in both %s and %s: %s", other, file, key)
			}
			seen[key] = file
			if i <= last {
				t.Errorf("%s reorders the merged list at %s", file, key)
			}
			last = i
		}
	}
	if len(seen) != len(merged) {
		t.Errorf("concern files list %d findings, merged list has %d", len(seen), len(merged))
	}
}

// TestACapOnOneConcernLeavesTheOthersWhole: the case the combined cap cannot
// serve. A concern with more findings than its file can hold is cut, says so
// in fields, and states the rule its head was kept by. Every other concern is
// listed in full.
func TestACapOnOneConcernLeavesTheOthersWhole(t *testing.T) {
	envs, names := recordsRun()
	var many []Finding
	for i := 0; i < maxConcernFindings+5; i++ {
		many = append(many, Finding{Severity: SeverityLow, Tool: "golangci-lint", Rule: "wsl", Message: "m", ArtifactPath: "main.go", Line: i + 1, Concern: ConcernLint})
	}
	merged := append(mergeFindings(envs), many...)
	files, _ := records(t, envs, names, merged, true)

	lint := files["lint.json"]
	if lint.Listing.Listed != maxConcernFindings || lint.Listing.Available != maxConcernFindings+6 || lint.Listing.Omitted != 6 {
		t.Errorf("lint listing = %+v, want %d listed of %d, 6 omitted", lint.Listing, maxConcernFindings, maxConcernFindings+6)
	}
	if lint.Listing.Rule != findingOrderRule {
		t.Errorf("a cut list must state its rule; got %q", lint.Listing.Rule)
	}
	if len(lint.Findings) != maxConcernFindings || lint.Findings[0].Rule != "errcheck" {
		t.Errorf("the head of the list was not kept: %d rows, first %q", len(lint.Findings), lint.Findings[0].Rule)
	}
	if sast := files["sast.json"]; len(sast.Findings) != 2 || sast.Listing.Omitted != 0 {
		t.Errorf("SAST lost rows to lint's cap: %+v", sast.Listing)
	}
}

// TestAConcernFileTracesToItsRun: every file names the checkout and the run,
// so one concern file handed to a reader on its own can be traced back.
func TestAConcernFileTracesToItsRun(t *testing.T) {
	envs, names := recordsRun()
	files, idx := records(t, envs, names, mergeFindings(envs), true)
	for file, rec := range files {
		if rec.SchemaVersion != concernsSchemaVersion || rec.Repo.CommitSHA != "abc" || rec.Run == nil || rec.Run.ID != "42" {
			t.Errorf("%s identity = %q %+v %+v", file, rec.SchemaVersion, rec.Repo, rec.Run)
		}
	}
	if idx.SchemaVersion != concernsSchemaVersion || idx.Repo.CommitSHA != "abc" || idx.Run == nil || idx.Run.ID != "42" {
		t.Errorf("index identity = %q %+v %+v", idx.SchemaVersion, idx.Repo, idx.Run)
	}

	// No run stated: no run property, in a file or in the index.
	sums, sidx := buildConcerns(envs, names)
	bare, bareIdx := concernRecords(sums, sidx, nil, repoContext{CommitSHA: "abc"}, nil, true)
	for file, rec := range bare {
		data, _ := json.Marshal(rec)
		if strings.Contains(string(data), `"run"`) {
			t.Errorf("%s has a run property with none stated: %s", file, data)
		}
	}
	if data, _ := json.Marshal(bareIdx); strings.Contains(string(data), `"run"`) {
		t.Errorf("index has a run property with none stated: %s", data)
	}
}

// TestAConcernFileReadsAsOneDocument: the encoded file keeps the verdict
// fields at the top level, where the index-only version had them, and says
// "none listed" as an empty array rather than leaving the field out.
func TestAConcernFileReadsAsOneDocument(t *testing.T) {
	envs, names := recordsRun()
	files, idx := records(t, envs, names, mergeFindings(envs), true)

	var sbom map[string]json.RawMessage
	data, err := json.Marshal(files["sbom.json"])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &sbom); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schemaVersion", "repo", "run", "concern", "passed", "outcome", "findingsCount", "tools", "findings", "listing", "report"} {
		if _, ok := sbom[key]; !ok {
			t.Errorf("sbom.json has no %q: %s", key, data)
		}
	}
	if string(sbom["findings"]) != "[]" {
		t.Errorf("sbom.json findings = %s, want []", sbom["findings"])
	}
	if string(sbom["report"]) != `"sbom.cdx.json"` {
		t.Errorf("sbom.json report = %s, want sbom.cdx.json", sbom["report"])
	}

	// Only the sbom concern points at a report, and only when it was written.
	if files["sast.json"].Report != "" {
		t.Errorf("sast.json points at %q", files["sast.json"].Report)
	}
	noSbom, _ := records(t, envs, names, mergeFindings(envs), false)
	if noSbom["sbom.json"].Report != "" {
		t.Errorf("sbom.json points at %q in a bundle with no inventory", noSbom["sbom.json"].Report)
	}

	var index map[string]json.RawMessage
	data, _ = json.Marshal(idx)
	if err := json.Unmarshal(data, &index); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schemaVersion", "repo", "run", "concerns", "notAnswered"} {
		if _, ok := index[key]; !ok {
			t.Errorf("index has no %q: %s", key, data)
		}
	}
}

// TestAFindingWithNoFileForItsConcernIsNotLost: a finding naming a concern no
// row in the run answers has no file of its own — writing one would claim the
// concern was checked. It is listed in unclassified.json, with the concern its
// producer gave it, and the index points there.
func TestAFindingWithNoFileForItsConcernIsNotLost(t *testing.T) {
	envs := []*envelope{env("quality", row("golangci-lint", ConcernLint, OutcomeClean, 0))}
	stray := Finding{Severity: SeverityHigh, Tool: "x", Rule: "r", Message: "m", Concern: ConcernIaC}
	files, idx := records(t, envs, []string{"01-quality.json"}, []Finding{stray}, true)

	if _, ok := files["iac.json"]; ok {
		t.Fatal("a file was written for a concern no row answers")
	}
	un, ok := files[unclassifiedFile]
	if !ok || len(un.Findings) != 1 || un.Findings[0].Concern != ConcernIaC {
		t.Fatalf("unclassified.json = %+v, want the stray finding with its concern kept", un)
	}
	if un.Tools == nil || len(un.Tools) != 0 {
		t.Errorf("unclassified.json tools = %v, want an empty list: no row is unclassified", un.Tools)
	}
	found := false
	for _, e := range idx.Concerns {
		if e.File == concernsDirName+"/"+unclassifiedFile {
			found = true
		}
	}
	if !found {
		t.Error("the index does not point at the file holding the stray finding")
	}
	for _, c := range idx.NotAnswered {
		if c == ConcernIaC {
			return
		}
	}
	t.Error("iac is no longer listed as not answered; one stray finding does not answer it")
}

// TestConcernRecordsLeaveTheirInputsAlone: the summaries and index the caller
// passed in are not extended, so a caller that also uses them for something
// else sees what it built.
func TestConcernRecordsLeaveTheirInputsAlone(t *testing.T) {
	envs := []*envelope{env("quality", row("golangci-lint", ConcernLint, OutcomeClean, 0))}
	sums, idx := buildConcerns(envs, []string{"01-quality.json"})
	before := len(idx.Concerns)
	concernRecords(sums, idx, []Finding{{Severity: SeverityLow, Rule: "r", Message: "m"}}, repoContext{}, nil, false)
	if _, ok := sums[unclassifiedFile]; ok || len(idx.Concerns) != before {
		t.Errorf("inputs were changed: summaries %v, index %d entries (was %d)", keys(sums), len(idx.Concerns), before)
	}
}

// TestAConcernFileSaysWhatItsToolsLeftOut: a concern with zero findings and
// suppressed or accepted ones beside it is not a clean answer, and the file
// says so as numbers, summed over its tools, with each tool's own texts on
// its row.
func TestAConcernFileSaysWhatItsToolsLeftOut(t *testing.T) {
	sast := env("security",
		SourceStatus{ModuleName: "security", Tool: "opengrep", Concern: ConcernSAST, Passed: true, Outcome: OutcomeClean,
			WarningsCount: 1, Warnings: []string{"opengrep: 2 findings suppressed in source"},
			Omitted: []Omission{{OmissionSuppressed, 2}}},
		SourceStatus{ModuleName: "security", Tool: "zizmor", Concern: ConcernSAST, Passed: true, Outcome: OutcomeClean,
			Omitted: []Omission{{OmissionSuppressed, 3}, {OmissionAccepted, 1}}},
		SourceStatus{ModuleName: "security", Tool: "trivy", Concern: ConcernSCA, Passed: true, Outcome: OutcomeClean},
	)
	files, _ := records(t, []*envelope{sast}, []string{"01-security.json"}, nil, false)

	if got := files["sast.json"].Omitted; !reflect.DeepEqual(got, []Omission{{OmissionSuppressed, 5}, {OmissionAccepted, 1}}) {
		t.Errorf("sast omitted = %+v, want 5 suppressed then 1 accepted", got)
	}
	if got := files["sast.json"].Tools[0].Warnings; !reflect.DeepEqual(got, []string{"opengrep: 2 findings suppressed in source"}) {
		t.Errorf("opengrep row warnings = %v", got)
	}
	if got := files["sca.json"].Omitted; got != nil {
		t.Errorf("sca omitted = %+v, want none", got)
	}
	data, _ := json.Marshal(files["sca.json"])
	if strings.Contains(string(data), `"omitted":[`) {
		t.Errorf("a concern that omitted nothing encodes an omitted list: %s", data)
	}
}

// TestOmissionsFoldInAFixedOrderAndKeepWhatTheyCannotName: two runs with the
// same omissions write the same bytes, and a reason this version does not
// know is still a count of findings left out.
func TestOmissionsFoldInAFixedOrderAndKeepWhatTheyCannotName(t *testing.T) {
	rows := []concernRow{
		{Omitted: []Omission{{"future-reason", 1}, {OmissionAccepted, 2}}},
		{Omitted: []Omission{{OmissionSuppressed, 4}, {OmissionAccepted, 0}, {"future-reason", 2}}},
	}
	want := []Omission{{OmissionSuppressed, 4}, {OmissionAccepted, 2}, {"future-reason", 3}}
	if got := foldOmitted(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("foldOmitted = %+v, want %+v", got, want)
	}
	if got := foldOmitted(nil); got != nil {
		t.Errorf("no rows folded to %+v", got)
	}
}

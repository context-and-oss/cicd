package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TestARowCarriesItsOwnTextsAndOmissions: the fused envelope's warnings[] and
// errors[] hold every scanner's texts with nothing saying whose is whose. The
// row says, and its counts count exactly what it carries.
func TestARowCarriesItsOwnTextsAndOmissions(t *testing.T) {
	rows := perToolSources(scopeSource, SeverityHigh,
		toolResult{
			Name: "opengrep", Concern: ConcernSAST, BySeverity: map[Severity]int{},
			Warnings: []string{"opengrep: 2 findings suppressed in source"},
			Omitted:  omissions(2, 0),
		},
		toolResult{
			Name: "trivy", Concern: ConcernSCA, BySeverity: map[Severity]int{SeverityHigh: 1},
			Err:      errors.New("trivy: one ecosystem was not read"),
			Warnings: []string{"security: VULN ACCEPTED — CVE-1 covered 3 finding(s)"},
			Omitted:  omissions(0, 3),
		},
		toolResult{Name: "gitleaks", Concern: ConcernSecrets, BySeverity: map[Severity]int{}},
	)

	sast := rows[0]
	if sast.WarningsCount != 1 || !reflect.DeepEqual(sast.Warnings, []string{"opengrep: 2 findings suppressed in source"}) {
		t.Errorf("opengrep warnings = %d %v", sast.WarningsCount, sast.Warnings)
	}
	if !reflect.DeepEqual(sast.Omitted, []Omission{{Reason: OmissionSuppressed, Count: 2}}) {
		t.Errorf("opengrep omitted = %+v", sast.Omitted)
	}
	// Zero findings with two suppressed is still CLEAN as an outcome — the
	// tool ran and counted nothing — and the omission is what says the zero
	// is not the whole story.
	if sast.FindingsCount != 0 || sast.Outcome != OutcomeClean {
		t.Errorf("opengrep count/outcome = %d %s", sast.FindingsCount, sast.Outcome)
	}

	sca := rows[1]
	if sca.ErrorsCount != 1 || !reflect.DeepEqual(sca.Errors, []string{"trivy: one ecosystem was not read"}) {
		t.Errorf("trivy errors = %d %v", sca.ErrorsCount, sca.Errors)
	}
	if !reflect.DeepEqual(sca.Omitted, []Omission{{Reason: OmissionAccepted, Count: 3}}) {
		t.Errorf("trivy omitted = %+v", sca.Omitted)
	}

	// A row with nothing to say carries no lists at all, so the encoded row
	// is the shape it was before this field existed.
	data, _ := json.Marshal(rows[2])
	for _, key := range []string{`"errors"`, `"warnings"`, `"omitted"`} {
		if strings.Contains(string(data), key) {
			t.Errorf("an empty row encodes %s: %s", key, data)
		}
	}
}

func TestOmissionsLeaveOutReasonsWithNothingToReport(t *testing.T) {
	cases := []struct {
		suppressed, accepted int
		want                 []Omission
	}{
		{0, 0, nil},
		{3, 0, []Omission{{OmissionSuppressed, 3}}},
		{0, 2, []Omission{{OmissionAccepted, 2}}},
		{1, 4, []Omission{{OmissionSuppressed, 1}, {OmissionAccepted, 4}}},
		{-1, -2, nil},
	}
	for _, c := range cases {
		if got := omissions(c.suppressed, c.accepted); !reflect.DeepEqual(got, c.want) {
			t.Errorf("omissions(%d, %d) = %+v, want %+v", c.suppressed, c.accepted, got, c.want)
		}
	}
}

// TestTheSuppressedCountIsTheWarningsCount: the number on the row and the
// sentence beside it are computed once, so they cannot disagree. Pending and
// rejected suppressions are not acceptances and are not counted.
func TestTheSuppressedCountIsTheWarningsCount(t *testing.T) {
	doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"Opengrep"}},"results":[
	  {"ruleId":"a","message":{"text":"m"},"suppressions":[{"kind":"inSource"}]},
	  {"ruleId":"b","message":{"text":"m"},"suppressions":[{"kind":"inSource","status":"accepted"}]},
	  {"ruleId":"c","message":{"text":"m"},"suppressions":[{"kind":"external","status":"underReview"}]},
	  {"ruleId":"d","message":{"text":"m"}}]}]}`)
	if got := sarifSuppressedCount(doc); got != 2 {
		t.Fatalf("suppressed count = %d, want 2", got)
	}
	if got := sarifSuppressionWarning("opengrep", doc); got != "opengrep: 2 findings suppressed in source" {
		t.Errorf("warning = %q", got)
	}
	if got := sarifOmissions(doc); !reflect.DeepEqual(got, []Omission{{OmissionSuppressed, 2}}) {
		t.Errorf("omissions = %+v", got)
	}
	for _, bad := range []string{``, `{`, `{"runs":null}`} {
		if got := sarifSuppressedCount(json.RawMessage(bad)); got != 0 {
			t.Errorf("sarifSuppressedCount(%q) = %d, want 0", bad, got)
		}
	}
}

// TestDependencyFindingsCarryTheirPackageAsFields: package, installed version
// and fixed version were only in the message, in English.
func TestDependencyFindingsCarryTheirPackageAsFields(t *testing.T) {
	doc, err := parseTrivyNative(json.RawMessage(`{"Results":[{"Target":"package-lock.json","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-1","PkgName":"left-pad","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Severity":"HIGH"},
	  {"VulnerabilityID":"CVE-2","PkgName":"right-pad","InstalledVersion":"2.0.0","Severity":"LOW"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Finding{}
	for _, f := range trivyFindings(doc) {
		got[f.Rule] = f
	}
	if f := got["CVE-1"]; f.Package != "left-pad" || f.InstalledVersion != "1.0.0" || f.FixedVersion != "1.0.1" {
		t.Errorf("CVE-1 = %+v", f)
	}
	if f := got["CVE-2"]; f.Package != "right-pad" || f.InstalledVersion != "2.0.0" || f.FixedVersion != "" {
		t.Errorf("CVE-2 = %+v; no fix was named, so none may be stated", f)
	}
}

func TestLicenceFindingsCarryTheirPackageAndLicence(t *testing.T) {
	res, err := evaluateLicenses(licenseDoc(`{"Category":"forbidden","Name":"AGPL-3.0","PkgName":"pkg","FilePath":"go.mod"}`), defaultPolicy(t), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Package != "pkg" || res.Findings[0].License != "AGPL-3.0" {
		t.Errorf("licence findings = %+v", res.Findings)
	}
}

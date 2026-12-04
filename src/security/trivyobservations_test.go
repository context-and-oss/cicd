package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func observationFixture(t *testing.T, data string) *trivyNativeDoc {
	t.Helper()
	doc, err := parseTrivyNative(json.RawMessage(data))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func observationsFromJSON(t *testing.T, original, gated *trivyNativeDoc) trivyNpmObservations {
	t.Helper()
	var got trivyNpmObservations
	if err := json.Unmarshal(npmObservations(original, gated), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNpmObservationsKeepTypedFactsAndNotAcceptedRows(t *testing.T) {
	const report = `{"Results":[{"Target":"app/package-lock.json","Type":"npm","Vulnerabilities":[
		{"VulnerabilityID":"fixture-advisory-1","PkgName":"@example/library","InstalledVersion":"2.4.1","FixedVersion":"2.4.3, 3.0.1","Title":"not an evidence field"},
		{"VulnerabilityID":"fixture-advisory-2","PkgName":"another-example","InstalledVersion":"1.0.0"}
	]},{"Target":"other/packages.lock.json","Type":"nuget","Vulnerabilities":[{"VulnerabilityID":"fixture-advisory-3"}]}]}`
	original := observationFixture(t, report)
	gated := observationFixture(t, report)
	gated.Results[0].Vulnerabilities = gated.Results[0].Vulnerabilities[:1]
	got := observationsFromJSON(t, original, gated)
	if got.Lockfile != "app/package-lock.json" || got.ObservedRows != 2 || got.LocallyAccepted != 1 || got.OmittedRows != 0 || !got.ObservationsOnly || len(got.Findings) != 1 {
		t.Fatalf("unexpected scope or counts: %+v", got)
	}
	want := trivyNpmObservation{Package: "@example/library", InstalledVersion: "2.4.1", AdvisoryID: "fixture-advisory-1", ReportedFixedHint: "2.4.3, 3.0.1"}
	if got.Findings[0] != want {
		t.Fatalf("typed finding = %+v, want %+v", got.Findings[0], want)
	}
	if strings.Contains(string(npmObservations(original, gated)), "not an evidence field") {
		t.Fatal("raw scanner title leaked into typed report")
	}
}

func TestNpmObservationsDistinguishObservedEmptyFromUnexamined(t *testing.T) {
	valid := observationFixture(t, `{"Results":[{"Target":"package-lock.json","Type":"npm","Packages":[{}]}]}`)
	got := observationsFromJSON(t, valid, valid)
	if got.ObservedRows != 0 || !got.ObservationsOnly || got.Findings == nil || len(got.Findings) != 0 {
		t.Fatalf("unexpected observed-empty report: %+v", got)
	}
	for _, data := range []string{
		`{"Results":[{"Target":"package-lock.json","Type":"npm"}]}`,
		`{"Results":[{"Target":"../package-lock.json","Type":"npm","Packages":[{}]}]}`,
		`{"Results":[{"Target":"package-lock.json","Type":"npm","Packages":[{}]},{"Target":"app/package-lock.json","Type":"npm","Packages":[{}]}]}`,
		`{"Results":[{"Target":"packages.lock.json","Type":"nuget","Packages":[{}]}]}`,
	} {
		doc := observationFixture(t, data)
		if result := npmObservations(doc, doc); result != nil {
			t.Fatalf("unsupported or unexamined scope produced a report: %s", result)
		}
	}
}

func TestNpmObservationsAccountForMissingIdentityAndBoundedRows(t *testing.T) {
	doc := observationFixture(t, `{"Results":[{"Target":"package-lock.json","Type":"npm","Vulnerabilities":[{"VulnerabilityID":"unbound-row"}]}]}`)
	for i := 0; i < trivyNpmObservationLimit+1; i++ {
		doc.Results[0].Vulnerabilities = append(doc.Results[0].Vulnerabilities, trivyVuln{VulnerabilityID: "fixture-advisory", PkgName: "example-library", InstalledVersion: "1.0.0"})
	}
	got := observationsFromJSON(t, doc, doc)
	if got.ObservedRows != trivyNpmObservationLimit+2 || got.OmittedRows != 2 || got.LocallyAccepted != 0 || len(got.Findings) != trivyNpmObservationLimit || !got.ObservationsOnly {
		t.Fatalf("bounded rows did not account for omissions: %+v", got)
	}
	if got.Findings[0].ReportedFixedHint != "" {
		t.Fatal("invented a fixed version")
	}
}

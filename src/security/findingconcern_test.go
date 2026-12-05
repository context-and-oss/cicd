package main

import (
	"encoding/json"
	"testing"
)

// The rows this module states outright, rather than leaving the aggregator to
// read out of a SARIF run, say which concern they answer themselves. Three
// envelopes carry such rows, and two of the three also carry runs answering a
// different concern, so "the envelope's concern" is not an answer the
// aggregator can fall back on for them.

// TestVulnerabilityRowsDeclareSCA: the source, archive and image scans each
// ship vulnerability rows beside a secrets run (and, in the source scan, SAST
// runs) under an envelope that declares no single concern.
func TestVulnerabilityRowsDeclareSCA(t *testing.T) {
	doc, err := parseTrivyNative(json.RawMessage(nativeReport))
	if err != nil {
		t.Fatalf("parseTrivyNative: %v", err)
	}
	findings := trivyFindings(doc)
	if len(findings) == 0 {
		t.Fatal("the fixture produced no vulnerability rows")
	}
	for _, f := range findings {
		if f.Concern != ConcernSCA {
			t.Errorf("%s declares %q, want sca", f.Rule, f.Concern)
		}
	}
}

// TestLicenceRowsDeclareLicenses.
func TestLicenceRowsDeclareLicenses(t *testing.T) {
	doc := licenseDoc(`{"Category":"forbidden","Name":"AGPL-3.0","PkgName":"pkg","FilePath":"go.mod"}`)
	res, err := evaluateLicenses(doc, defaultPolicy(t), nil, nil)
	if err != nil {
		t.Fatalf("evaluateLicenses: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v, want one", res.Findings)
	}
	if got := res.Findings[0].Concern; got != ConcernLicenses {
		t.Errorf("licence row declares %q, want licenses", got)
	}
}

// TestDASTRowsDeclareDAST: both shapes of ZAP row, the alert with instances
// and the alert that names none.
func TestDASTRowsDeclareDAST(t *testing.T) {
	got, err := parseZAPReport(json.RawMessage(zapNativeReport))
	if err != nil {
		t.Fatalf("parseZAPReport: %v", err)
	}
	if len(got.Findings) == 0 {
		t.Fatal("the fixture produced no DAST rows")
	}
	located, unlocated := 0, 0
	for _, f := range got.Findings {
		if f.Concern != ConcernDAST {
			t.Errorf("%s at %q declares %q, want dast", f.Rule, f.ArtifactPath, f.Concern)
		}
		if f.ArtifactPath == "" {
			unlocated++
		} else {
			located++
		}
	}
	if located == 0 {
		t.Error("the fixture has no alert with an instance, so that branch went unchecked")
	}

	// An alert with no instances takes a different branch; cover it directly
	// if the shared fixture does not.
	if unlocated == 0 {
		bare := json.RawMessage(`{"site":[{"@name":"https://example.test","alerts":[
		  {"pluginid":"10020","alert":"Missing header","riskcode":"2","count":"1","instances":[]}]}]}`)
		parsed, err := parseZAPReport(bare)
		if err != nil {
			t.Fatalf("parseZAPReport(bare): %v", err)
		}
		if len(parsed.Findings) != 1 || parsed.Findings[0].Concern != ConcernDAST {
			t.Errorf("an alert with no instances produced %+v, want one dast row", parsed.Findings)
		}
	}
}

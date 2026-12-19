package main

import (
	"encoding/json"
	"strings"
	"testing"
)

type classifiedResult struct {
	RuleID     string `json:"ruleId"`
	Properties struct {
		Meta struct {
			Concern  string `json:"concern"`
			Category string `json:"category"`
			Source   string `json:"classificationSource"`
		} `json:"cicdFindingMetadata"`
	} `json:"properties"`
}

func classifiedResults(t *testing.T, doc json.RawMessage) map[string]classifiedResult {
	t.Helper()
	var parsed struct {
		Runs []struct {
			Results []classifiedResult `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatalf("document does not parse: %v\n%s", err, doc)
	}
	out := map[string]classifiedResult{}
	for _, run := range parsed.Runs {
		for _, r := range run.Results {
			out[r.RuleID] = r
		}
	}
	return out
}

// TestZizmorFindingsAreClassifiedOnZizmorsWord: zizmor tags its audits, and
// an audit tagged security is a security finding because zizmor says so. One
// without the tag is left unclassified, not assumed.
func TestZizmorFindingsAreClassifiedOnZizmorsWord(t *testing.T) {
	doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"zizmor","rules":[
	  {"id":"zizmor/template-injection","properties":{"tags":["security"]}},
	  {"id":"zizmor/some-future-audit","properties":{"tags":["pedantic"]}}]}},
	  "results":[{"ruleId":"zizmor/template-injection","message":{"text":"m"}},
	             {"ruleId":"zizmor/some-future-audit","message":{"text":"m"}}]}]}`)
	got := classifiedResults(t, classifySARIF(doc, byRuleTags))
	if r := got["zizmor/template-injection"]; r.Properties.Meta.Category != "security" || r.Properties.Meta.Source != "scanner-metadata" {
		t.Errorf("tagged audit = %+v, want security from scanner-metadata", r.Properties.Meta)
	}
	if r := got["zizmor/some-future-audit"]; r.Properties.Meta.Category != "" {
		t.Errorf("untagged audit was classified %+v", r.Properties.Meta)
	}
}

// TestAnalyzerFindingsAreClassifiedByTheirRuleCategory: the Roslyn leg keeps
// only rules the analyzer files under Security; the result is classified by
// that rule property, and by rule index when it names no rule id.
func TestAnalyzerFindingsAreClassifiedByTheirRuleCategory(t *testing.T) {
	doc := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"roslyn-analyzers","rules":[
	  {"id":"CA3001","properties":{"category":"Security"}},
	  {"id":"CA1000","properties":{"category":"Design"}}]}},
	  "results":[{"ruleId":"CA3001","message":{"text":"m"}},
	             {"ruleId":"CA1000","message":{"text":"m"}},
	             {"ruleIndex":0,"message":{"text":"by index"}}]}]}`)
	out := classifySARIF(doc, byRuleCategory)
	got := classifiedResults(t, out)
	if r := got["CA3001"]; r.Properties.Meta.Category != "security" || r.Properties.Meta.Source != "scanner-metadata" {
		t.Errorf("CA3001 = %+v", r.Properties.Meta)
	}
	if r := got["CA1000"]; r.Properties.Meta.Category != "" {
		t.Errorf("a Design rule was classified %+v", r.Properties.Meta)
	}
	if r := got[""]; r.Properties.Meta.Category != "security" {
		t.Errorf("result by rule index = %+v, want security", r.Properties.Meta)
	}
}

// TestAResultsOwnCategoryIsKept: a category already on a result is the
// scanner's statement about that one finding, and every other metadata field
// survives the stamp.
func TestAResultsOwnCategoryIsKept(t *testing.T) {
	doc := json.RawMessage(`{"runs":[{"results":[
	  {"ruleId":"a","message":{"text":"m"},"properties":{"tags":["x"],"cicdFindingMetadata":{"concern":"sast","category":"style","classificationSource":"scanner-metadata"}}},
	  {"ruleId":"b","message":{"text":"m"},"properties":{"cicdFindingMetadata":{"concern":"sast","confidence":"HIGH"}}}]}]}`)
	out := classifySARIF(doc, allSecurity)
	got := classifiedResults(t, out)
	if r := got["a"]; r.Properties.Meta.Category != "style" || r.Properties.Meta.Source != "scanner-metadata" {
		t.Errorf("own category overwritten: %+v", r.Properties.Meta)
	}
	if r := got["b"]; r.Properties.Meta.Category != "security" || r.Properties.Meta.Source != "producer" || r.Properties.Meta.Concern != "sast" {
		t.Errorf("b = %+v, want security from producer with its concern kept", r.Properties.Meta)
	}
	if !strings.Contains(string(out), `"confidence":"HIGH"`) || !strings.Contains(string(out), `"tags":["x"]`) {
		t.Errorf("other metadata was lost:\n%s", out)
	}
}

// TestClassificationNeverCostsADocument: whatever cannot be classified is
// returned exactly as it arrived, and nested values the tool wrote are
// carried through undecoded.
func TestClassificationNeverCostsADocument(t *testing.T) {
	for name, in := range map[string]string{
		"empty":              ``,
		"not json":           `{"runs":`,
		"no runs":            `{"version":"2.1.0"}`,
		"empty runs":         `{"runs":[]}`,
		"no results":         `{"runs":[{"results":[]}]}`,
		"bag not an object":  `{"runs":[{"results":[{"ruleId":"a","properties":"x"}]}]}`,
		"meta not an object": `{"runs":[{"results":[{"ruleId":"a","properties":{"cicdFindingMetadata":7}}]}]}`,
	} {
		if got := string(classifySARIF(json.RawMessage(in), allSecurity)); got != in {
			t.Errorf("%s: %q became %q", name, in, got)
		}
	}
	nested := `{"ruleId":"a","rank":1.50,"locations":[{"physicalLocation":{"region":{"startLine":12345678901234567890}}}]`
	out := string(classifySARIF(json.RawMessage(`{"runs":[{"results":[`+nested+`}]}]}`), allSecurity))
	if !strings.Contains(out, `"rank":1.50`) || !strings.Contains(out, `12345678901234567890`) {
		t.Errorf("a nested value was re-encoded:\n%s", out)
	}
}

// TestTheSourceScanClassifiesEachToolByWhatDecidesIt: in the merged source
// document, the analyzers and zizmor are classified from their rules, the
// secrets scanner by what it is, and Opengrep is left to its own rule
// metadata, which the scan projected before this point.
func TestTheSourceScanClassifiesEachToolByWhatDecidesIt(t *testing.T) {
	sast := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"Opengrep"}},"results":[{"ruleId":"og","message":{"text":"m"}}]}]}`)
	roslyn := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"roslyn-analyzers","rules":[{"id":"CA3001","properties":{"category":"Security"}}]}},"results":[{"ruleId":"CA3001","message":{"text":"m"}}]}]}`)
	zizmor := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"zizmor","rules":[{"id":"zizmor/self-repository","properties":{"tags":["security"]}}]}},"results":[{"ruleId":"zizmor/self-repository","message":{"text":"m"}}]}]}`)
	secrets := json.RawMessage(`{"runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"aws-access-token","message":{"text":"m"}}]}]}`)
	got := classifiedResults(t, sourceScanSARIF(sast, roslyn, zizmor, secrets))

	want := map[string][2]string{
		"og":                     {"", ""},
		"CA3001":                 {"security", "scanner-metadata"},
		"zizmor/self-repository": {"security", "scanner-metadata"},
		"aws-access-token":       {"security", "producer"},
	}
	for rule, w := range want {
		m := got[rule].Properties.Meta
		if m.Category != w[0] || m.Source != w[1] {
			t.Errorf("%s = %q from %q, want %q from %q", rule, m.Category, m.Source, w[0], w[1])
		}
	}
}

func TestVulnerabilityAndDASTRowsAreSecurityByWhatTheScanIs(t *testing.T) {
	doc, err := parseTrivyNative(json.RawMessage(`{"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1.0.0","Severity":"HIGH"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range trivyFindings(doc) {
		if f.Category != "security" || f.ClassificationSource != "producer" {
			t.Errorf("vulnerability %s = %q from %q", f.Rule, f.Category, f.ClassificationSource)
		}
	}
	parsed, err := parseZAPReport(json.RawMessage(zapNativeReport))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range parsed.Findings {
		if f.Category != "security" || f.ClassificationSource != "producer" {
			t.Errorf("DAST %s = %q from %q", f.Rule, f.Category, f.ClassificationSource)
		}
	}
}

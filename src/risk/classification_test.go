package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestEveryInfraPolicyStatesItsClassification: a policy's domain label
// ("data", "identity", "ops") does not say whether its finding is a security
// issue — "ops" holds a container running as root beside a missing tag — so
// each of cicd's own policies states it, as their author. A new policy that
// forgets fails here instead of shipping findings an agent cannot filter.
func TestEveryInfraPolicyStatesItsClassification(t *testing.T) {
	files, err := filepath.Glob("policy/infra/*.rego")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)finding := \{(.*?)\n\t\}`)
	stated := regexp.MustCompile(`"classification": "(security|maintainability)",`)
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.rego") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range block.FindAllStringSubmatch(string(data), -1) {
			checked++
			if n := len(stated.FindAllString(m[1], -1)); n != 1 {
				t.Errorf("%s: a finding states %d classifications, want exactly one:\n%s", f, n, m[1])
			}
		}
	}
	if checked < 27 {
		t.Fatalf("checked %d policy findings; the pattern no longer matches the policies", checked)
	}
}

// TestAPolicysClassificationReachesItsSARIFResult: conftest puts every key
// of a violation's finding object but msg into metadata; the classification
// travels from there to the result the aggregator reads, as the policy's own
// statement.
func TestAPolicysClassificationReachesItsSARIFResult(t *testing.T) {
	out := `[{"filename":"Dockerfile","failures":[
	  {"msg":"DOCKER-001: container runs as root","metadata":{"id":"DOCKER-001","severity":"high","classification":"security"}},
	  {"msg":"TAG-001: missing tag","metadata":{"id":"TAG-001","severity":"low","classification":"maintainability"}},
	  {"msg":"X-1: unstated","metadata":{"id":"X-1","severity":"low"}},
	  {"msg":"X-2: made up","metadata":{"id":"X-2","severity":"low","classification":"vibes"}}]}]`
	parsed, err := parseConftestViolations(out)
	if err != nil {
		t.Fatal(err)
	}
	var viols []reportViol
	for _, v := range parsed {
		viols = append(viols, reportViol{Msg: v.Msg, Severity: string(normalizeSeverity(v.Severity)), PolicyID: v.PolicyID, File: v.Filename, Classification: v.Classification})
	}
	raw, err := buildRiskSARIF(viols, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string `json:"ruleId"`
				Properties struct {
					Meta *struct {
						Concern  string `json:"concern"`
						Category string `json:"category"`
						Source   string `json:"classificationSource"`
					} `json:"cicdFindingMetadata"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"DOCKER-001": "security", "TAG-001": "maintainability", "X-1": "", "X-2": ""}
	for _, r := range doc.Runs[0].Results {
		w := want[r.RuleID]
		if w == "" {
			if r.Properties.Meta != nil {
				t.Errorf("%s carries metadata %+v, want none", r.RuleID, *r.Properties.Meta)
			}
			continue
		}
		if r.Properties.Meta == nil || r.Properties.Meta.Category != w || r.Properties.Meta.Source != "scanner-metadata" || r.Properties.Meta.Concern != "iac" {
			t.Errorf("%s metadata = %+v, want %s from scanner-metadata under iac", r.RuleID, r.Properties.Meta, w)
		}
	}
	for _, rule := range doc.Runs[0].Tool.Driver.Rules {
		if _, ok := rule.Properties["cicdFindingMetadata"]; ok {
			t.Errorf("a rule carries per-finding metadata: %v", rule.Properties)
		}
	}
}

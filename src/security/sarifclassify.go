package main

import (
	"encoding/json"
	"strings"
)

// Each finding's category — security, correctness, maintainability, style —
// written onto the SARIF result it came from, in the cicdFindingMetadata
// property the aggregator already reads, with the source that decided it.
//
// A concern says which tool produced a finding, not what the finding is. SAST
// holds a zizmor note about workflow hygiene beside an injection flow, and an
// agent asked for security issues needs the difference per finding. The
// category is taken from what decides it and nothing else:
//
//   - the matching rule's own metadata ("scanner-metadata"): an analyzer
//     rule's category, a zizmor audit's tags;
//   - what the leg is ("producer"): every Gitleaks finding is a committed
//     secret, every taint finding an untrusted-input flow from cicd's rules.
//
// Opengrep is not classified here: its rules carry a category in their own
// metadata and semgrep_metadata.py has always projected it.
//
// Untagged, so the unit suite reaches it.

const (
	categorySecurity = "security"
	sourceScanner    = "scanner-metadata"
	sourceProducer   = "producer"
	findingMetadata  = "cicdFindingMetadata"
)

// sarifRuleMeta is what a SARIF rule says about itself that a classifier may
// read: its identifier, its tags and its category property.
type sarifRuleMeta struct {
	ID       string
	Tags     []string
	Category string
}

// classifier returns a category and the source that decided it for one
// rule, or "" when nothing decides it — the result is then left unclassified,
// which a reader sees as unknown.
type classifier func(rule sarifRuleMeta) (category, source string)

// classifySARIF writes a category onto every result a classifier decides.
//
// A result that already carries a category keeps it: the scanner's own
// statement about one finding is more specific than anything said about all
// of them. Every other field of the result's metadata is kept as it was.
//
// Only the result objects, their property bags and the metadata object are
// re-encoded; every other value is carried through undecoded. A document, a
// run or a result that does not have the expected shape is returned as it
// arrived — classification must never cost a finding.
func classifySARIF(raw json.RawMessage, classify classifier) json.RawMessage {
	if len(raw) == 0 || classify == nil {
		return raw
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return raw
	}
	var runs []json.RawMessage
	if json.Unmarshal(doc["runs"], &runs) != nil || len(runs) == 0 {
		return raw
	}
	changed := false
	for i, r := range runs {
		if out, ok := classifyRun(r, classify); ok {
			runs[i] = out
			changed = true
		}
	}
	if !changed {
		return raw
	}
	encoded, err := json.Marshal(runs)
	if err != nil {
		return raw
	}
	doc["runs"] = encoded
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

// classifyRun classifies one run's results and reports whether it changed.
func classifyRun(raw json.RawMessage, classify classifier) (json.RawMessage, bool) {
	var run map[string]json.RawMessage
	if json.Unmarshal(raw, &run) != nil || run == nil {
		return raw, false
	}
	var results []json.RawMessage
	if json.Unmarshal(run["results"], &results) != nil || len(results) == 0 {
		return raw, false
	}
	byID, byIndex := runRules(run)
	changed := false
	for i, r := range results {
		var res map[string]json.RawMessage
		if json.Unmarshal(r, &res) != nil || res == nil {
			continue
		}
		var ruleID string
		_ = json.Unmarshal(res["ruleId"], &ruleID)
		rule, ok := byID[ruleID]
		if !ok {
			var idx int
			if json.Unmarshal(res["ruleIndex"], &idx) == nil && idx >= 0 && idx < len(byIndex) {
				rule = byIndex[idx]
			} else {
				rule = sarifRuleMeta{ID: ruleID}
			}
		}
		category, source := classify(rule)
		if category == "" || source == "" {
			continue
		}
		if out, ok := withCategory(res, category, source); ok {
			results[i] = out
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	encoded, err := json.Marshal(results)
	if err != nil {
		return raw, false
	}
	run["results"] = encoded
	out, err := json.Marshal(run)
	if err != nil {
		return raw, false
	}
	return out, true
}

// runRules indexes a run's rule metadata by id and by position.
func runRules(run map[string]json.RawMessage) (map[string]sarifRuleMeta, []sarifRuleMeta) {
	var tool struct {
		Driver struct {
			Rules []struct {
				ID         string `json:"id"`
				Properties struct {
					Tags     []string `json:"tags"`
					Category string   `json:"category"`
				} `json:"properties"`
			} `json:"rules"`
		} `json:"driver"`
	}
	byID := map[string]sarifRuleMeta{}
	if json.Unmarshal(run["tool"], &tool) != nil {
		return byID, nil
	}
	byIndex := make([]sarifRuleMeta, 0, len(tool.Driver.Rules))
	for _, r := range tool.Driver.Rules {
		meta := sarifRuleMeta{ID: r.ID, Tags: r.Properties.Tags, Category: r.Properties.Category}
		byIndex = append(byIndex, meta)
		if r.ID != "" {
			byID[r.ID] = meta
		}
	}
	return byID, byIndex
}

// withCategory sets category and classificationSource in a result's metadata
// unless it already names a category. False when nothing changed.
func withCategory(res map[string]json.RawMessage, category, source string) (json.RawMessage, bool) {
	props := map[string]json.RawMessage{}
	if raw, ok := res["properties"]; ok {
		if json.Unmarshal(raw, &props) != nil || props == nil {
			return nil, false
		}
	}
	meta := map[string]json.RawMessage{}
	if raw, ok := props[findingMetadata]; ok {
		if json.Unmarshal(raw, &meta) != nil || meta == nil {
			return nil, false
		}
	}
	if existing, ok := meta["category"]; ok && string(existing) != `""` && string(existing) != "null" {
		return nil, false
	}
	meta["category"], _ = json.Marshal(category)
	meta["classificationSource"], _ = json.Marshal(source)
	encodedMeta, err := json.Marshal(meta)
	if err != nil {
		return nil, false
	}
	props[findingMetadata] = encodedMeta
	encodedProps, err := json.Marshal(props)
	if err != nil {
		return nil, false
	}
	res["properties"] = encodedProps
	out, err := json.Marshal(res)
	if err != nil {
		return nil, false
	}
	return out, true
}

// allSecurity classifies every result as a security finding, decided by cicd
// from what the leg is. For a tool whose every finding is of one kind.
func allSecurity(sarifRuleMeta) (string, string) { return categorySecurity, sourceProducer }

// byRuleCategory classifies a result by its rule's category property, as the
// Roslyn analyzers state it. The leg keeps only rules in the Security
// category, so in practice every result is one; a rule that says otherwise is
// left unclassified rather than assumed.
func byRuleCategory(rule sarifRuleMeta) (string, string) {
	if strings.EqualFold(rule.Category, roslynSecurityCategory) {
		return categorySecurity, sourceScanner
	}
	return "", ""
}

// byRuleTags classifies a result by its rule's tags, as zizmor states them:
// an audit tagged "security" is a security finding on zizmor's word. An audit
// without the tag is left unclassified.
func byRuleTags(rule sarifRuleMeta) (string, string) {
	for _, tag := range rule.Tags {
		if strings.EqualFold(strings.TrimSpace(tag), categorySecurity) {
			return categorySecurity, sourceScanner
		}
	}
	return "", ""
}

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func recordFixture() (repoContext, *envelope) {
	repo, e := dependencyExample()
	e.SchemaVersion, e.Passed, e.Outcome = evidenceSchemaVersion, false, OutcomeFindings
	e.FindingsCount = 1
	e.FindingsBySeverity = map[Severity]int{SeverityHigh: 1}
	e.Sources[0].FindingsCount = 1
	e.Sources[0].Examined = &Examined{Unit: "resolved packages", Count: 2}
	e.GenericReport = json.RawMessage(`{"lockfile":"package-lock.json","observationsOnly":true,"observedRows":1,
		"locallyAcceptedRows":0,"omittedRows":0,"findings":[{"package":"example-library","installedVersion":"2.4.1",
		"advisoryId":"fixture-advisory","reportedFixedHint":"2.4.3"}]}`)
	e.Findings = []Finding{{Tool: "trivy", Concern: ConcernSCA, Rule: "fixture-advisory",
		ArtifactPath: "package-lock.json", Severity: SeverityHigh, Message: "unrelated-finding-prose"}}
	// Unrelated evidence in the same fused envelope must not cross this boundary.
	e.SARIFReport = json.RawMessage(`{"runs":[{"marker":"synthetic-sarif-contents"}]}`)
	e.CycloneDXReport = json.RawMessage(`{"marker":"synthetic-unrelated-sbom"}`)
	e.Errors = []string{"synthetic-other-scanner-error"}
	e.Warnings = []string{"synthetic-other-scanner-warning"}
	return repo, e
}

func rawRecordParts(t *testing.T, envs ...*envelope) []string {
	t.Helper()
	raws := make([]string, len(envs))
	for i, e := range envs {
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		raws[i] = string(data)
	}
	return raws
}

func readDependencyRecord(t *testing.T, repo repoContext, envs []*envelope, raws []string) (dependencyRecord, []byte) {
	t.Helper()
	raw, err := compactDependencyRecord(repo, envs, raws)
	if err != nil || len(raw) == 0 || len(raw) > dependencyCompanionLimit {
		t.Fatalf("record length %d, error %v", len(raw), err)
	}
	var record dependencyRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.SchemaVersion != "dependency-record/1.0" || record.Repo.RepoURL != repo.RepoURL ||
		record.Repo.CommitSHA != repo.CommitSHA || record.Repo.Branch != repo.Branch {
		t.Fatalf("unexpected scope: %+v", record)
	}
	return record, raw
}

func TestDependencyRecordCopiesOnlyBoundDependencyFacts(t *testing.T) {
	repo, e := recordFixture()
	envs := []*envelope{e}
	raws := rawRecordParts(t, e)
	got, raw := readDependencyRecord(t, repo, envs, raws)
	scope := got.Source
	if got.Status != "observed-findings" || scope == nil || scope.Outcome != OutcomeFindings || scope.SourceFindings != 1 ||
		scope.ResolvedPackages != 2 || scope.ObservedRows != 1 || scope.Tool != "trivy" || scope.Scope != "security-source" ||
		scope.Concern != ConcernSCA || scope.Lockfile != "package-lock.json" || len(scope.Findings) != 1 ||
		scope.Findings[0] != (dependencyRecordFinding{"example-library", "2.4.1", "fixture-advisory", SeverityHigh}) ||
		scope.OriginalPart != "parts/01-security-security-source.json" ||
		scope.OriginalPartSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(raws[0]))) {
		t.Fatalf("unexpected record: %s", raw)
	}
	for _, disallowed := range []string{"synthetic-", "unrelated-finding-prose", "reportedFixedHint", "2.4.3"} {
		if bytes.Contains(raw, []byte(disallowed)) {
			t.Fatalf("copied out-of-scope field %q", disallowed)
		}
	}
}

func TestDependencyRecordDistinguishesTrivyVulnerabilitiesFromInventory(t *testing.T) {
	repo, e := recordFixture()
	sca := e.Sources[0]
	inventory := SourceStatus{Tool: "trivy", Scope: "security-source", Concern: ConcernSBOM,
		Outcome: OutcomeClean, Passed: true, Examined: &Examined{Unit: "components", Count: 9}}
	for _, tc := range []struct {
		name   string
		rows   []SourceStatus
		status string
		reason string
	}{
		{"sca before inventory", []SourceStatus{sca, inventory}, "observed-findings", ""},
		{"inventory before sca", []SourceStatus{inventory, sca}, "observed-findings", ""},
		{"two sca sources", []SourceStatus{sca, inventory, sca}, "review-required", "ambiguous-sca-status"},
		{"inventory only", []SourceStatus{inventory}, "unsupported", "missing-sca-status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.Sources = tc.rows
			got, raw := readDependencyRecord(t, repo, []*envelope{e}, rawRecordParts(t, e))
			if got.Status != tc.status || got.Reason != tc.reason {
				t.Fatalf("expected %s %s, got %s", tc.status, tc.reason, raw)
			}
			if tc.reason != "" {
				if got.Source != nil {
					t.Fatalf("unexpected scope in refusal: %s", raw)
				}
			} else if got.Source == nil || got.Source.ResolvedPackages != 2 || got.Source.Concern != ConcernSCA || len(got.Source.Findings) != 1 {
				t.Fatalf("record did not use only the SCA result: %s", raw)
			}
		})
	}
}

func TestDependencyRecordUnrelatedTruncationDoesNotChangeEitherVerdict(t *testing.T) {
	repo, source := recordFixture()
	other := &envelope{ModuleName: "quality", Outcome: OutcomeError, Errors: []string{"synthetic-other-error"}}
	for i := 0; i < 1100; i++ {
		other.Findings = append(other.Findings, Finding{Severity: SeverityCritical, Tool: "synthetic-style", Line: i + 1})
	}
	other.FindingsCount = len(other.Findings)
	other.FindingsBySeverity = map[Severity]int{SeverityCritical: len(other.Findings)}
	envs := []*envelope{source, other}
	combined := buildCombined(moduleName, moduleStage, repo, envs, time.Now())
	rows, warning := capFindings(combined.Findings)
	if combined.Passed || warning == "" || len(rows) != 1000 {
		t.Fatal("expected a failed full verdict with truncated finding rows")
	}
	for _, row := range rows {
		if row.Rule == "fixture-advisory" {
			t.Fatal("expected combined row to be omitted")
		}
	}
	raws := rawRecordParts(t, envs...)
	_, a := readDependencyRecord(t, repo, envs[:1], raws[:1])
	_, b := readDependencyRecord(t, repo, envs, raws)
	if !bytes.Equal(a, b) || combined.Passed {
		t.Fatal("unrelated report changed the dependency record or a failed full verdict")
	}
}

func TestDependencyRecordRefusesPartialOrUnboundEvidence(t *testing.T) {
	for name, control := range map[string]struct {
		change func(*envelope)
		reason string
	}{
		"unbound repo":         {func(e *envelope) { e.Repo.Branch = "other" }, "unbound-source-part"},
		"failed scanner":       {func(e *envelope) { e.Sources[0].Outcome, e.Sources[0].ErrorsCount = OutcomeError, 1 }, "unusable-sca-status"},
		"incomplete scanner":   {func(e *envelope) { e.Sources[0].Examined.Partial = 1 }, "unusable-sca-status"},
		"warning without text": {func(e *envelope) { e.Sources[0].WarningsCount = 1; e.Warnings = nil }, "source-warnings"},
		"error count":          {func(e *envelope) { e.Sources[0].ErrorsCount = 1 }, "unusable-sca-status"},
		"missing typed scope":  {func(e *envelope) { e.GenericReport = nil }, "missing-typed-observations"},
		"unaccounted rows":     {func(e *envelope) { e.Sources[0].FindingsCount = 2 }, "unbound-finding-identity"},
		"wrong field":          {func(e *envelope) { e.Findings[0].Concern = ConcernSAST }, "unbound-finding-identity"},
		"ambiguous row":        {func(e *envelope) { e.Findings = append(e.Findings, e.Findings[0]); e.Sources[0].FindingsCount++ }, "unbound-finding-identity"},
		"line-specific row":    {func(e *envelope) { e.Findings[0].Line = 1 }, "unbound-finding-identity"},
		"non-root lockfile": {func(e *envelope) {
			e.GenericReport = json.RawMessage(bytes.ReplaceAll(e.GenericReport, []byte("package-lock.json"), []byte("sub/package-lock.json")))
		}, "unsupported-lockfile-scope"},
		"omitted observation": {func(e *envelope) {
			e.GenericReport = json.RawMessage(bytes.ReplaceAll(e.GenericReport, []byte(`"omittedRows":0`), []byte(`"omittedRows":1`)))
			e.GenericReport = json.RawMessage(bytes.ReplaceAll(e.GenericReport, []byte(`"observedRows":1`), []byte(`"observedRows":2`)))
		}, "accepted-or-omitted-observations"},
	} {
		t.Run(name, func(t *testing.T) {
			repo, e := recordFixture()
			control.change(e)
			got, raw := readDependencyRecord(t, repo, []*envelope{e}, rawRecordParts(t, e))
			if got.Status == "observed-findings" || got.Status == "observed-empty" || got.Reason != control.reason || got.Source != nil {
				t.Fatalf("expected status-only result %q: %s", control.reason, raw)
			}
		})
	}
}

func TestDependencyRecordBoundsSourceAndRequiresExplicitZero(t *testing.T) {
	repo, e := recordFixture()
	parts := rawRecordParts(t, e)
	for name, control := range map[string]struct{ raw, reason string }{
		"over cap":               {parts[0] + strings.Repeat(" ", dependencyRecordPartCap), "source-part-over-cap"},
		"missing warning count":  {strings.ReplaceAll(parts[0], `,"warningsCount":0`, ""), "unusable-sca-status"},
		"missing accepted count": {strings.ReplaceAll(parts[0], `"locallyAcceptedRows":0,`, ""), "invalid-typed-observations"},
	} {
		t.Run(name, func(t *testing.T) {
			// Decode from the same bytes, just as Wrap does.
			var changed envelope
			if err := json.Unmarshal([]byte(control.raw), &changed); err != nil {
				t.Fatal(err)
			}
			got, raw := readDependencyRecord(t, repo, []*envelope{&changed}, []string{control.raw})
			if got.Status != "review-required" || got.Reason != control.reason || got.Source != nil {
				t.Fatalf("expected %q hold: %s", control.reason, raw)
			}
		})
	}
}

func TestDependencyRecordDistinguishesObservedEmptyFromMissing(t *testing.T) {
	repo, e := recordFixture()
	e.GenericReport = json.RawMessage(`{"lockfile":"package-lock.json","observationsOnly":true,"observedRows":0,
		"locallyAcceptedRows":0,"omittedRows":0,"findings":[]}`)
	e.Findings = nil
	e.Sources[0].Outcome, e.Sources[0].FindingsCount, e.Sources[0].Passed = OutcomeClean, 0, true
	got, raw := readDependencyRecord(t, repo, []*envelope{e}, rawRecordParts(t, e))
	if got.Status != "observed-empty" || got.Source == nil || got.Source.Findings == nil || len(got.Source.Findings) != 0 {
		t.Fatalf("expected an explicit observed empty record: %s", raw)
	}
	e.GenericReport = nil
	got, raw = readDependencyRecord(t, repo, []*envelope{e}, rawRecordParts(t, e))
	if got.Status != "unsupported" || got.Source != nil {
		t.Fatalf("missing report mistaken for observed empty: %s", raw)
	}
	got, raw = readDependencyRecord(t, repo, []*envelope{e, e}, rawRecordParts(t, e, e))
	if got.Status != "review-required" || got.Reason != "ambiguous-source-part" || got.Source != nil {
		t.Fatalf("multiple source reports accepted: %s", raw)
	}
}

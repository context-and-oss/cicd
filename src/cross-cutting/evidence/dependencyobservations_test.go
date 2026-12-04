package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func dependencyExample() (repoContext, *envelope) {
	repo := repoContext{RepoURL: "https://example.test/owner/example", CommitSHA: strings.Repeat("a", 40), Branch: "main"}
	return repo, &envelope{
		ModuleName: "security", Tool: toolInfo{Name: "security-source"}, Repo: repo,
		GenericFormat: "trivy-npm-observations/1.0",
		GenericReport: json.RawMessage(`{"lockfile":"app/package-lock.json","observedRows":3,"locallyAcceptedRows":1,"omittedRows":1,
			"observationsOnly":true,"findings":[{"package":"example-library","installedVersion":"2.4.1","advisoryId":"fixture-advisory","reportedFixedHint":"2.4.3","message":"not part of the projection"}]}`),
		Sources: []SourceStatus{{Tool: "trivy", Scope: "security-source", Concern: ConcernSCA, Outcome: OutcomeFindings}},
	}
}

func TestDependencyObservationsUseExactSourcePartNotCombinedFindings(t *testing.T) {
	repo, source := dependencyExample()
	other := &envelope{ModuleName: "quality", Findings: make([]Finding, 1100)}
	for i := range other.Findings {
		other.Findings[i].Message = "unrelated combined finding"
	}
	original, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	data := dependencyObservations(repo, []*envelope{other, source}, []string{"unrelated bytes", string(original)})
	var got dependencyCompanion
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != "dependency-observations/1.0" || got.Repo.CommitSHA != repo.CommitSHA || got.Repo.Branch != repo.Branch ||
		got.Source != "parts/"+partFileName(1, source) || got.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) || got.SourceOutcome != OutcomeFindings {
		t.Fatalf("unbound companion: %+v", got)
	}
	if got.Observations.ObservedRows != 3 || got.Observations.LocallyAccepted != 1 || got.Observations.OmittedRows != 1 ||
		!got.Observations.ObservationsOnly || len(got.Observations.Findings) != 1 || got.Observations.Findings[0].InstalledVersion != "2.4.1" {
		t.Fatalf("not the original typed observations: %+v", got.Observations)
	}
	if strings.Contains(string(data), "not part of the projection") || strings.Contains(string(data), "unrelated combined finding") {
		t.Fatalf("non-contract data escaped into the companion: %s", data)
	}
}

func TestDependencyObservationsRefuseUnboundOrAmbiguousReports(t *testing.T) {
	for name, change := range map[string]func(*repoContext, *envelope) []*envelope{
		"changed commit": func(_ *repoContext, e *envelope) []*envelope {
			e.Repo.CommitSHA = strings.Repeat("b", 40)
			return []*envelope{e}
		},
		"wrong branch": func(_ *repoContext, e *envelope) []*envelope {
			e.Repo.Branch = "other"
			return []*envelope{e}
		},
		"application scope": func(repo *repoContext, e *envelope) []*envelope {
			repo.AppID = "example-app"
			return []*envelope{e}
		},
		"multiple sources": func(_ *repoContext, e *envelope) []*envelope { return []*envelope{e, e} },
		"unknown format": func(_ *repoContext, e *envelope) []*envelope {
			e.GenericFormat = "other/1.0"
			return []*envelope{e}
		},
		"no scan status": func(_ *repoContext, e *envelope) []*envelope {
			e.Sources = nil
			return []*envelope{e}
		},
		"unaccounted rows": func(_ *repoContext, e *envelope) []*envelope {
			e.GenericReport = json.RawMessage(strings.Replace(string(e.GenericReport), `"observedRows":3`, `"observedRows":4`, 1))
			return []*envelope{e}
		},
		"oversized": func(_ *repoContext, e *envelope) []*envelope {
			e.GenericReport = json.RawMessage(strings.Repeat(" ", dependencyCompanionLimit+1))
			return []*envelope{e}
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo, source := dependencyExample()
			envs := change(&repo, source)
			if data := dependencyObservations(repo, envs, make([]string, len(envs))); data != nil {
				t.Fatalf("unexpected artifact: %s", data)
			}
		})
	}
}

func TestDependencyObservationsDoNotTurnAnErroredScanIntoClean(t *testing.T) {
	repo, source := dependencyExample()
	source.Sources[0].Outcome = OutcomeError
	source.GenericReport = json.RawMessage(`{"lockfile":"package-lock.json","observationsOnly":true,"findings":[]}`)
	data := dependencyObservations(repo, []*envelope{source}, []string{"fixture source bytes"})
	var got dependencyCompanion
	if json.Unmarshal(data, &got) != nil || got.SourceOutcome != OutcomeError || !got.Observations.ObservationsOnly || len(got.Observations.Findings) != 0 {
		t.Fatalf("errored observation lost its status: %s", data)
	}
}

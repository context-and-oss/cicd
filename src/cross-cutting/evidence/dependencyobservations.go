package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"
)

const dependencyObservationsFilename = "dependency-observations.json"
const npmObservationsFormat = "trivy-npm-observations/1.0"
const dependencyCompanionLimit = 64 * 1024

type npmObservation struct {
	Package           string `json:"package"`
	InstalledVersion  string `json:"installedVersion"`
	AdvisoryID        string `json:"advisoryId"`
	ReportedFixedHint string `json:"reportedFixedHint,omitempty"`
}

type npmObservationsPart struct {
	Lockfile         string           `json:"lockfile"`
	ObservedRows     int              `json:"observedRows"`
	LocallyAccepted  int              `json:"locallyAcceptedRows"`
	OmittedRows      int              `json:"omittedRows"`
	ObservationsOnly bool             `json:"observationsOnly"`
	Findings         []npmObservation `json:"findings"`
}

type dependencyCompanion struct {
	SchemaVersion string              `json:"schemaVersion"`
	Repo          repoContext         `json:"repo"`
	Source        string              `json:"source"`
	SourceSHA256  string              `json:"sourceSha256"`
	SourceOutcome Outcome             `json:"sourceOutcome"`
	Observations  npmObservationsPart `json:"observations"`
}

// dependencyObservations packages exactly one repository-scoped source report,
// never deriving observations from combined/truncated findings or the merged
// SBOM. No file means no supported report, not a clean scan. This optional
// file has no effect on existing findings, verdicts or publication authority.
func dependencyObservations(repo repoContext, envs []*envelope, raws []string) []byte {
	if repo.AppID != "" || len(repo.SourcePaths) != 0 || !dependencyText(repo.RepoURL, 512) ||
		!dependencyText(repo.Branch, 256) || len(repo.CommitSHA) != 40 ||
		strings.Trim(repo.CommitSHA, "0123456789abcdef") != "" || len(envs) != len(raws) {
		return nil
	}
	index := -1
	for i, e := range envs {
		if e.GenericFormat != npmObservationsFormat {
			continue
		}
		// If several producers claim the same format, don't pick a winner.
		if index != -1 || e.ModuleName != "security" || e.Tool.Name != "security-source" ||
			e.Repo.RepoURL != repo.RepoURL || e.Repo.CommitSHA != repo.CommitSHA || e.Repo.Branch != repo.Branch ||
			e.Repo.AppID != "" || len(e.Repo.SourcePaths) != 0 {
			return nil
		}
		index = i
	}
	if index == -1 {
		return nil
	}
	e := envs[index]
	var sourceOutcome Outcome
	found := false
	for _, source := range e.Sources {
		if source.Tool != "trivy" || source.Concern != ConcernSCA || source.Scope != "security-source" {
			continue
		}
		if found || (source.Outcome != OutcomeClean && source.Outcome != OutcomeFindings && source.Outcome != OutcomeError) {
			return nil
		}
		found, sourceOutcome = true, source.Outcome
	}
	if !found || len(e.GenericReport) > dependencyCompanionLimit {
		return nil
	}
	var observations npmObservationsPart
	if json.Unmarshal(e.GenericReport, &observations) != nil || !observations.valid() {
		return nil
	}
	sum := sha256.Sum256([]byte(raws[index]))
	data, err := json.Marshal(dependencyCompanion{
		SchemaVersion: "dependency-observations/1.0", Repo: repoContext{RepoURL: repo.RepoURL, CommitSHA: repo.CommitSHA, Branch: repo.Branch},
		Source: "parts/" + partFileName(index, e), SourceSHA256: hex.EncodeToString(sum[:]), SourceOutcome: sourceOutcome,
		Observations: observations,
	})
	if err != nil || len(data) > dependencyCompanionLimit {
		return nil
	}
	return data
}

func (r npmObservationsPart) valid() bool {
	if !r.ObservationsOnly || !dependencyText(r.Lockfile, 256) || path.Clean(r.Lockfile) != r.Lockfile || path.IsAbs(r.Lockfile) ||
		strings.HasPrefix(r.Lockfile, "../") || strings.ContainsAny(r.Lockfile, "\\:") || path.Base(r.Lockfile) != "package-lock.json" ||
		r.ObservedRows < 0 || r.LocallyAccepted < 0 || r.LocallyAccepted > r.ObservedRows || r.OmittedRows < 0 ||
		r.OmittedRows > r.ObservedRows-r.LocallyAccepted || r.Findings == nil || len(r.Findings) > 64 ||
		len(r.Findings) != r.ObservedRows-r.LocallyAccepted-r.OmittedRows {
		return false
	}
	for _, f := range r.Findings {
		if !dependencyText(f.Package, 214) || !dependencyText(f.InstalledVersion, 128) || !dependencyText(f.AdvisoryID, 128) ||
			(f.ReportedFixedHint != "" && !dependencyText(f.ReportedFixedHint, 256)) {
			return false
		}
	}
	return true
}

func dependencyText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

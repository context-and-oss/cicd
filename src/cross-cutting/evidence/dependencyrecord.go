package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const (
	dependencyRecordFilename = "dependency-record.json"
	dependencyRecordVersion  = "dependency-record/1.0"
	dependencyRecordPartCap  = 4 << 20
)

var (
	dependencyPackage  = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
	dependencyVersion  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	dependencyAdvisory = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

type dependencyRecord struct {
	SchemaVersion string                 `json:"schemaVersion"`
	Repo          repoContext            `json:"repo"`
	Status        string                 `json:"status"`
	Reason        string                 `json:"reason,omitempty"`
	Source        *dependencyRecordScope `json:"source,omitempty"`
}

type dependencyRecordScope struct {
	Tool                string                    `json:"tool"`
	Scope               string                    `json:"scope"`
	Concern             Concern                   `json:"concern"`
	Outcome             Outcome                   `json:"outcome"`
	SourceFindings      int                       `json:"sourceFindings"`
	ResolvedPackages    int                       `json:"resolvedPackages"`
	Errors              int                       `json:"errors"`
	Warnings            int                       `json:"warnings"`
	Lockfile            string                    `json:"lockfile"`
	ObservedRows        int                       `json:"observedRows"`
	LocallyAcceptedRows int                       `json:"locallyAcceptedRows"`
	OmittedRows         int                       `json:"omittedRows"`
	OriginalPart        string                    `json:"originalPart"`
	OriginalPartSHA256  string                    `json:"originalPartSha256"`
	Findings            []dependencyRecordFinding `json:"findings"`
}

type dependencyRecordFinding struct {
	Package          string   `json:"package"`
	InstalledVersion string   `json:"installedVersion"`
	AdvisoryID       string   `json:"advisoryId"`
	Severity         Severity `json:"severity"`
}

// compactDependencyRecord is the producer's dependency-only record, not a copy
// of the fused security envelope. The original part pointer supports audit
// traceability when that archive is separately available. A consumer must bind
// these exact record bytes to a trusted run independently of that pointer.
func compactDependencyRecord(repo repoContext, envs []*envelope, raws []string) ([]byte, error) {
	if repo.AppID != "" || len(repo.SourcePaths) != 0 || !dependencyText(repo.RepoURL, 512) ||
		!dependencyText(repo.Branch, 256) || len(repo.CommitSHA) != 40 ||
		strings.Trim(repo.CommitSHA, "0123456789abcdef") != "" {
		return nil, nil
	}
	out := dependencyRecord{SchemaVersion: dependencyRecordVersion,
		Repo: repoContext{RepoURL: repo.RepoURL, Branch: repo.Branch, CommitSHA: repo.CommitSHA}}
	scope, status, reason := inspectDependencyRecord(out.Repo, envs, raws)
	out.Source, out.Status, out.Reason = scope, status, reason
	if status == "" {
		return nil, nil
	}
	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	if len(data) > dependencyCompanionLimit {
		out.Source, out.Status, out.Reason = nil, "review-required", "record-over-cap"
		return json.Marshal(out)
	}
	return data, nil
}

func inspectDependencyRecord(repo repoContext, envs []*envelope, raws []string) (*dependencyRecordScope, string, string) {
	review := func(reason string) (*dependencyRecordScope, string, string) { return nil, "review-required", reason }
	if len(envs) != len(raws) {
		return review("misaligned-parts")
	}
	index := -1
	for i, e := range envs {
		if e == nil {
			return review("misaligned-parts")
		}
		if (e.ModuleName != "security" || e.Tool.Name != "security-source") && e.GenericFormat != npmObservationsFormat {
			continue
		}
		if index != -1 {
			return review("ambiguous-source-part")
		}
		index = i
	}
	if index < 0 {
		return nil, "", ""
	}
	e, raw := envs[index], raws[index]
	if e.ModuleName != "security" || e.Tool.Name != "security-source" || e.Repo.AppID != "" || len(e.Repo.SourcePaths) != 0 ||
		e.Repo.RepoURL != repo.RepoURL || e.Repo.CommitSHA != repo.CommitSHA || e.Repo.Branch != repo.Branch {
		return review("unbound-source-part")
	}
	if e.SchemaVersion != evidenceSchemaVersion {
		return nil, "unsupported", "unsupported-source-schema"
	}
	if len(raw) > dependencyRecordPartCap {
		return review("source-part-over-cap")
	}
	// The raw and parsed envelope are the aligned inputs of Wrap. Read typed
	// counters with presence checks: absent counters must not look like zero.
	type counts struct {
		Tool     string  `json:"tool"`
		Scope    string  `json:"scope"`
		Concern  Concern `json:"concern"`
		Findings *int    `json:"findingsCount"`
		Errors   *int    `json:"errorsCount"`
		Warnings *int    `json:"warningsCount"`
	}
	var accounting struct {
		Sources []counts `json:"sources"`
	}
	if json.NewDecoder(strings.NewReader(raw)).Decode(&accounting) != nil || len(accounting.Sources) != len(e.Sources) {
		return review("unusable-sca-status")
	}
	var scan *SourceStatus
	for i, s := range e.Sources {
		// Trivy also supplies an SBOM row in this scope. Test uniqueness
		// only among dependency vulnerability rows, not inventory rows.
		if s.Tool != "trivy" || s.Scope != "security-source" || s.Concern != ConcernSCA {
			continue
		}
		if scan != nil {
			return review("ambiguous-sca-status")
		}
		c := accounting.Sources[i]
		if c.Tool != s.Tool || c.Scope != s.Scope || c.Concern != s.Concern || c.Findings == nil || *c.Findings != s.FindingsCount ||
			c.Errors == nil || *c.Errors != s.ErrorsCount || c.Warnings == nil || *c.Warnings != s.WarningsCount {
			return review("unusable-sca-status")
		}
		scan = &e.Sources[i]
	}
	if scan == nil || scan.Outcome == OutcomeSkipped {
		return nil, "unsupported", "missing-sca-status"
	}
	if scan.ErrorsCount != 0 || (scan.Outcome != OutcomeClean && scan.Outcome != OutcomeFindings) || scan.FindingsCount < 0 ||
		(scan.Outcome == OutcomeClean) != (scan.FindingsCount == 0) || (scan.Outcome == OutcomeClean && !scan.Passed) ||
		scan.Examined == nil || scan.Examined.Unit != "resolved packages" || scan.Examined.Count <= 0 || scan.Examined.Partial != 0 {
		return review("unusable-sca-status")
	}
	// Trivy reports scope/acceptance uncertainty through its source warning
	// count. Until it has a narrower typed distinction, hold every warning
	// rather than classify or disclose arbitrary warning text.
	if scan.WarningsCount != 0 {
		return review("source-warnings")
	}
	if e.GenericFormat != npmObservationsFormat || len(e.GenericReport) == 0 {
		return nil, "unsupported", "missing-typed-observations"
	}
	var observation struct {
		npmObservationsPart
		Observed *int `json:"observedRows"`
		Accepted *int `json:"locallyAcceptedRows"`
		Omitted  *int `json:"omittedRows"`
	}
	if len(e.GenericReport) > dependencyCompanionLimit || json.Unmarshal(e.GenericReport, &observation) != nil ||
		observation.Observed == nil || observation.Accepted == nil || observation.Omitted == nil {
		return review("invalid-typed-observations")
	}
	obs := observation.npmObservationsPart
	obs.ObservedRows, obs.LocallyAccepted, obs.OmittedRows = *observation.Observed, *observation.Accepted, *observation.Omitted
	if !obs.valid() {
		return review("invalid-typed-observations")
	}
	if obs.LocallyAccepted != 0 || obs.OmittedRows != 0 {
		return review("accepted-or-omitted-observations")
	}
	if obs.Lockfile != "package-lock.json" {
		return nil, "unsupported", "unsupported-lockfile-scope"
	}
	findings, err := dependencyRecordFindings(e.Findings, scan.FindingsCount, obs)
	if err != nil {
		return review("unbound-finding-identity")
	}
	status := "observed-findings"
	if len(findings) == 0 {
		status = "observed-empty"
	}
	digest := sha256.Sum256([]byte(raw))
	return &dependencyRecordScope{
		Tool: scan.Tool, Scope: scan.Scope, Concern: scan.Concern, Outcome: scan.Outcome,
		SourceFindings: scan.FindingsCount, ResolvedPackages: scan.Examined.Count, Errors: scan.ErrorsCount, Warnings: scan.WarningsCount,
		Lockfile: obs.Lockfile, ObservedRows: obs.ObservedRows, LocallyAcceptedRows: obs.LocallyAccepted, OmittedRows: obs.OmittedRows,
		OriginalPart: partsDirName + "/" + partFileName(index, e), OriginalPartSHA256: hex.EncodeToString(digest[:]), Findings: findings,
	}, status, ""
}

func dependencyRecordFindings(rows []Finding, reported int, obs npmObservationsPart) ([]dependencyRecordFinding, error) {
	findings := make([]dependencyRecordFinding, len(obs.Findings))
	byRule := make(map[string]int, len(findings))
	for i, f := range obs.Findings {
		_, duplicate := byRule[f.AdvisoryID]
		if duplicate || !dependencyAdvisory.MatchString(f.AdvisoryID) || !dependencyPackage.MatchString(f.Package) ||
			len(f.InstalledVersion) > 32 || !dependencyVersion.MatchString(f.InstalledVersion) {
			return nil, fmt.Errorf("unsupported or ambiguous observation")
		}
		byRule[f.AdvisoryID] = i
		findings[i] = dependencyRecordFinding{Package: f.Package, InstalledVersion: f.InstalledVersion, AdvisoryID: f.AdvisoryID}
	}
	count := 0
	for _, row := range rows {
		if row.Tool != "trivy" || row.Concern != ConcernSCA {
			continue
		}
		count++
		if row.ArtifactPath != obs.Lockfile {
			continue
		}
		i, ok := byRule[row.Rule]
		if !ok || row.Line != 0 || findings[i].Severity != "" || severityOrder(row.Severity) == 0 {
			return nil, fmt.Errorf("unsupported or ambiguous original row")
		}
		findings[i].Severity = row.Severity
	}
	if count != reported {
		return nil, fmt.Errorf("source count mismatch")
	}
	for _, f := range findings {
		if f.Severity == "" {
			return nil, fmt.Errorf("missing original row")
		}
	}
	return findings, nil
}

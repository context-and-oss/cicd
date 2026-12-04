package main

import (
	"encoding/json"
	"path"
	"strings"
)

const trivyNpmObservationsFormat = "trivy-npm-observations/1.0"
const trivyNpmObservationLimit = 64

type trivyNpmObservation struct {
	Package           string `json:"package"`
	InstalledVersion  string `json:"installedVersion"`
	AdvisoryID        string `json:"advisoryId"`
	ReportedFixedHint string `json:"reportedFixedHint,omitempty"`
}

type trivyNpmObservations struct {
	Lockfile         string                `json:"lockfile"`
	ObservedRows     int                   `json:"observedRows"`
	LocallyAccepted  int                   `json:"locallyAcceptedRows"`
	OmittedRows      int                   `json:"omittedRows"`
	ObservationsOnly bool                  `json:"observationsOnly"`
	Findings         []trivyNpmObservation `json:"findings"`
}

// npmObservations preserves typed facts from the same parsed filesystem scan,
// before cross-tool aggregation can truncate finding details. It is not a
// completeness claim: upstream filters, the lockfile digest and advisory
// ranges are outside this projection. A fixed hint is not a minimal fix.
func npmObservations(original, gated *trivyNativeDoc) json.RawMessage {
	if original == nil || gated == nil {
		return nil
	}
	var lockfile string
	var observed, resolved int
	for _, result := range original.Results {
		if result.Type != "npm" {
			continue
		}
		// Scope to one unambiguous checkout-relative package-lock target.
		if lockfile != "" || !observationText(result.Target, 256) ||
			path.Clean(result.Target) != result.Target || path.IsAbs(result.Target) ||
			strings.HasPrefix(result.Target, "../") || strings.ContainsAny(result.Target, "\\:") ||
			path.Base(result.Target) != "package-lock.json" {
			return nil
		}
		lockfile = result.Target
		observed, resolved = len(result.Vulnerabilities), len(result.Packages)
	}
	if lockfile == "" || (observed == 0 && resolved == 0) {
		return nil
	}
	report := trivyNpmObservations{Lockfile: lockfile, ObservedRows: observed, ObservationsOnly: true, Findings: []trivyNpmObservation{}}
	for _, result := range gated.Results {
		if result.Type != "npm" || result.Target != lockfile {
			continue
		}
		report.LocallyAccepted = observed - len(result.Vulnerabilities)
		if report.LocallyAccepted < 0 {
			return nil
		}
		for _, v := range result.Vulnerabilities {
			if len(report.Findings) == trivyNpmObservationLimit ||
				!observationText(v.PkgName, 214) || !observationText(v.InstalledVersion, 128) ||
				!observationText(v.VulnerabilityID, 128) || (v.FixedVersion != "" && !observationText(v.FixedVersion, 256)) {
				report.OmittedRows++
				continue
			}
			report.Findings = append(report.Findings, trivyNpmObservation{
				Package: v.PkgName, InstalledVersion: v.InstalledVersion, AdvisoryID: v.VulnerabilityID,
				ReportedFixedHint: v.FixedVersion,
			})
		}
		// Concrete scalar-and-slice structs have no fallible JSON fields.
		data, _ := json.Marshal(report)
		return data
	}
	return nil
}

func observationText(s string, max int) bool {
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

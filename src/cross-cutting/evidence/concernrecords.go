package main

// The files under concerns/ as a reader receives them: each concern's verdict,
// the run it belongs to, and that concern's findings, in one document.
//
// concerns/ began as an index of pointers. A concern file restated the counts
// and named the part each row came from, and the findings stayed in
// findings.sarif and parts/. That was a deliberate trade: a copy doubles the
// largest documents and can disagree with the original. It left the question
// a concern file exists to answer one hop short. On a measured run of this
// repository's own pipeline, concerns/sast.json reported fourteen findings and
// pointed at a part of 1.7 MB whose SARIF carried twenty-seven results, thirteen
// of them suppressed — following the pointer gave the wrong count, and the
// flat list in combined-evidence.json could not be filtered by concern because
// no finding said which concern it answered. A reader, or an agent, asking
// "what did SAST find in this run?" had no file that answered it.
//
// So each concern file now carries its own findings. The two risks the
// pointer design avoided are closed differently:
//
//   - Disagreement. The per-concern lists are not derived separately. They
//     are a partition of the one merged list combined-evidence.json is cut
//     from, in the same total order, so a finding is in exactly one concern
//     file and in the same position relative to its neighbours.
//     TestConcernFindingsPartitionTheMergedList holds that.
//   - Size. Each file has its own cap, stated in the file. A run whose lint
//     findings fill the combined list's cap still lists every SAST finding in
//     concerns/sast.json, which is the case the combined cap cannot serve.
//
// The part pointers stay: they are how a reader gets from a row to the
// verbatim envelope.

const (
	// concernsSchemaVersion names the shape of every file under concerns/.
	// It moves on its own, apart from the evidence envelope's SchemaVersion,
	// because these files are not envelopes and a reader of one should not
	// have to learn the other's history.
	//
	// 1.1 added each row's own errors, warnings and omissions, and the
	// concern's omissions summed by reason. Every addition is optional, so a
	// reader of 1.0 reads a 1.1 file unchanged.
	//
	// 1.2 added each index entry's omissions, so a reader of the index alone
	// sees that a CLEAN concern set findings aside.
	concernsSchemaVersion = "concerns/1.2"

	// maxConcernFindings bounds the findings one concern file lists.
	//
	// The same figure as maxCombinedFindings, and a separate constant on
	// purpose: the combined list is shared by every concern, so a run with
	// thousands of formatter rows used to cut SAST findings out of the only
	// list that had them. Here each concern has the whole allowance to itself,
	// and eleven files of at most this many rows stay far inside the transfer
	// ceiling described on maxCombinedFindings.
	maxConcernFindings = 1000

	// sbomReport is the bundle file the sbom concern's inventory is in.
	sbomReport = "sbom.cdx.json"
)

// concernListing says how complete a concern file's findings list is, in
// fields rather than in a sentence, so a reader can tell "listed none" from
// "listed some of them" without parsing prose.
//
// Available is the number of findings the aggregator could itemise for this
// concern, before this file's cap. It can be lower than the concern's
// findingsCount: the count is what the tools reported, and a tool may report a
// count without a payload this aggregator can read row by row. findingsCount
// stays authoritative, exactly as it is in combined-evidence.json.
type concernListing struct {
	// Listed is the number of rows in findings.
	Listed int `json:"listed"`
	// Available is how many rows this concern had before the cap.
	Available int `json:"available"`
	// Omitted is Available minus Listed: the rows the cap removed.
	Omitted int `json:"omitted"`
	// Rule is the order the rows are in and the cap keeps the head of.
	// Stated only when the cap removed something, because only then does a
	// reader need to know which rows were kept.
	Rule string `json:"rule,omitempty"`
}

// concernRecord is one file under concerns/.
//
// concernSummary is embedded rather than restated, so the verdict fields keep
// the names and meanings they had in the index-only version of this file and
// a reader of the old shape still finds them where it looked.
type concernRecord struct {
	SchemaVersion string `json:"schemaVersion"`
	// Repo is the checkout this run judged; Run, when the caller stated it,
	// is the CI run that judged it. Both are here so one concern file can be
	// traced to its run without opening another document.
	Repo repoContext  `json:"repo"`
	Run  *RunIdentity `json:"run,omitempty"`
	concernSummary
	// Report names the bundle file that holds this concern's full report,
	// for a concern whose evidence is a document rather than a list of
	// findings. Only the sbom concern has one today.
	Report string `json:"report,omitempty"`
	// Findings is this concern's share of the merged findings, in the order
	// combined-evidence.json uses, capped at maxConcernFindings. An empty
	// array, never null: none listed is a statement.
	Findings []Finding      `json:"findings"`
	Listing  concernListing `json:"listing"`
}

// concernIndexRecord is concerns/index.json.
type concernIndexRecord struct {
	SchemaVersion string       `json:"schemaVersion"`
	Repo          repoContext  `json:"repo"`
	Run           *RunIdentity `json:"run,omitempty"`
	concernIndex
}

// concernRecords turns the run's concern summaries into the files a reader
// receives, keyed by file name, and the index that lists them.
//
// findings must be the merged list before capFindings: the cap on the
// combined list is exactly what a per-concern file exists to escape.
//
// A finding goes to the file of the concern it names. One that names no
// concern goes to unclassified.json, beside the rows whose producer declared
// none. So does one that names a concern no row in this run answers: there is
// no file for that concern to hold it, because a file would assert that the
// concern was checked. It keeps its concern field, so a reader of
// unclassified.json can see what its producer said. The case is not reachable
// from today's producers, each of which declares a finding's concern only
// beside a row declaring the same one; it is handled so that a future producer
// that breaks the pairing loses no finding. When it is the only reason for
// unclassified.json to exist, that file has no tools, and its index entry is
// the one entry the combined envelope's concerns block does not repeat,
// because that block folds rows and there are none.
//
// sbomWritten says whether sbom.cdx.json is in the bundle; the sbom concern
// points at it only then.
func concernRecords(summaries map[string]concernSummary, idx concernIndex, findings []Finding,
	repo repoContext, run *RunIdentity, sbomWritten bool) (map[string]concernRecord, concernIndexRecord) {
	// Copied, so the caller's map is not extended behind its back.
	all := make(map[string]concernSummary, len(summaries)+1)
	for file, sum := range summaries {
		all[file] = sum
	}
	summaries = all

	byFile := map[string][]Finding{}
	for _, f := range findings {
		file := string(f.Concern) + ".json"
		if _, ok := summaries[file]; f.Concern == "" || !ok {
			file = unclassifiedFile
		}
		byFile[file] = append(byFile[file], f)
	}
	if _, ok := summaries[unclassifiedFile]; !ok && len(byFile[unclassifiedFile]) > 0 {
		sum := summariseConcern("", nil)
		sum.Tools = []concernRow{}
		summaries[unclassifiedFile] = sum
		idx.Concerns = append(append([]concernEntry{}, idx.Concerns...), entryFor(unclassifiedFile, sum))
	}

	records := make(map[string]concernRecord, len(summaries))
	for file, sum := range summaries {
		listed, listing := capConcernFindings(byFile[file])
		rec := concernRecord{
			SchemaVersion:  concernsSchemaVersion,
			Repo:           repo,
			Run:            run,
			concernSummary: sum,
			Findings:       listed,
			Listing:        listing,
		}
		if sum.Concern == ConcernSBOM && sbomWritten {
			rec.Report = sbomReport
		}
		records[file] = rec
	}
	return records, concernIndexRecord{
		SchemaVersion: concernsSchemaVersion,
		Repo:          repo,
		Run:           run,
		concernIndex:  idx,
	}
}

// capConcernFindings takes the head of one concern's findings and says, in
// fields, what it left out. The list arrives in the merged total order and is
// not reordered, so the rows kept are the ones the combined list would keep
// for the same concern, by the rule it states.
func capConcernFindings(findings []Finding) ([]Finding, concernListing) {
	listing := concernListing{Available: len(findings)}
	if len(findings) > maxConcernFindings {
		findings = findings[:maxConcernFindings]
		listing.Rule = findingOrderRule
	}
	if findings == nil {
		findings = []Finding{}
	}
	listing.Listed = len(findings)
	listing.Omitted = listing.Available - listing.Listed
	return findings, listing
}

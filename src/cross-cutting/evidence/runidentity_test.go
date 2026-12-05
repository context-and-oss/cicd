package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestRunIdentityIsRecordedWhenStated: an aggregation told its run URL, id,
// attempt and head commit carries exactly those, and repo.commitSha still names
// the scanned commit.
func TestRunIdentityIsRecordedWhenStated(t *testing.T) {
	run, err := ciRunIdentity("https://ci.example.test/runs/42", "42", 2, "headabc")
	if err != nil {
		t.Fatal(err)
	}
	want := RunIdentity{URL: "https://ci.example.test/runs/42", ID: "42", Attempt: 2, HeadSHA: "headabc"}
	if run == nil || *run != want {
		t.Fatalf("run = %+v, want %+v", run, want)
	}

	repo := repoContext{RepoURL: "https://example.test/repo", CommitSHA: "mergedef", Branch: "main"}
	combined := buildCombined(moduleName, moduleStage, repo, []*envelope{intentEnvelope(OutcomeClean)}, time.Now())
	combined.Run = run
	data, err := json.Marshal(combined)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Repo struct {
			CommitSHA string `json:"commitSha"`
		} `json:"repo"`
		Run map[string]any `json:"run"`
	}
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Repo.CommitSHA != "mergedef" {
		t.Errorf("repo.commitSha = %q, want the scanned commit", back.Repo.CommitSHA)
	}
	wantWire := map[string]any{
		"url": "https://ci.example.test/runs/42", "id": "42",
		"attempt": float64(2), "headSha": "headabc",
	}
	if len(back.Run) != len(wantWire) {
		t.Fatalf("run = %v, want exactly %v", back.Run, wantWire)
	}
	for k, v := range wantWire {
		if back.Run[k] != v {
			t.Errorf("run.%s = %v, want %v", k, back.Run[k], v)
		}
	}

	// A partly stated run carries only what was stated.
	partial, err := ciRunIdentity("", "", 0, "headabc")
	if err != nil || partial == nil || *partial != (RunIdentity{HeadSHA: "headabc"}) {
		t.Fatalf("partial run = %+v, %v", partial, err)
	}
	data, _ = json.Marshal(partial)
	if string(data) != `{"headSha":"headabc"}` {
		t.Errorf("partial run encodes as %s", data)
	}

	if _, err := ciRunIdentity("", "", -1, ""); err == nil {
		t.Error("a negative attempt was accepted")
	}
}

// TestRunIdentityIsAbsentWhenNotStated: with none of the run arguments the
// encoded combined envelope has no run property — not an empty object, not
// zeros.
func TestRunIdentityIsAbsentWhenNotStated(t *testing.T) {
	for _, blank := range [][2]string{{"", ""}, {"  ", "\t"}} {
		run, err := ciRunIdentity(blank[0], blank[1], 0, "")
		if err != nil {
			t.Fatal(err)
		}
		if run != nil {
			t.Fatalf("run = %+v for no stated values, want nil", run)
		}
	}

	repo := repoContext{RepoURL: "https://example.test/repo", CommitSHA: "abc", Branch: "main"}
	combined := buildCombined(moduleName, moduleStage, repo, []*envelope{intentEnvelope(OutcomeClean)}, time.Now())
	combined.Run, _ = ciRunIdentity("", "", 0, "")
	data, err := json.Marshal(combined)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if raw, ok := doc["run"]; ok {
		t.Fatalf("encoded envelope has a run property: %s", raw)
	}
	if strings.Contains(string(data), `"run"`) {
		t.Fatalf("encoded envelope mentions run: %s", data)
	}
}

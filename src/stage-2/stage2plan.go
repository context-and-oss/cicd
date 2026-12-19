// What Run decides before it calls a domain module: whether the consumer owns
// test execution, which inputs are refused, which legs exist and in what
// order, and what a leg that produced nothing is recorded as.
//
// Untagged (no //go:build !unit_test): main.go carries the Dagger build tag
// because the generated SDK panics outside a session, and for as long as these
// rules lived beside the dag calls no test could reach them.
package main

import (
	"fmt"
	"time"
)

// byoTestRequested says whether the consumer supplied its own test execution.
// Either input means quality.Test runs and quality.Check runs lint-only
// (ADR-002); missing the legs case here would run cicd's own per-language
// tests *and* the declared legs — two verdicts on the same code, and the
// composite budget paying for both.
func byoTestRequested(testCmd, testLegs string) bool {
	return testCmd != "" || testLegs != ""
}

// validateStage2Inputs refuses the inputs no leg could act on, in the order
// Run checked them before: parallelism, the node project limit, then a
// prepared container with nothing to run in it. The messages are what the
// composites and scripts/smoke/stage-orchestrators.sh see.
func validateStage2Inputs(parallelism, nodeProjectLimit int, hasPrepared, byoTest bool) error {
	if err := ValidateParallelism(parallelism); err != nil {
		return err
	}
	if nodeProjectLimit < 1 {
		return fmt.Errorf("node-project-limit must be positive")
	}
	if hasPrepared && !byoTest {
		return fmt.Errorf("prepared execution requires witnessed BYO tests")
	}
	return nil
}

// stage2Leg is one leg's evidence beside the name it is recorded under and the
// concerns it exists to answer.
type stage2Leg[T any] struct {
	name string
	// concerns is what this leg would have reported on, used only when it
	// produced no evidence at all. See unusableEvidence.
	concerns []Concern
	value    T
}

// stage2Legs is the leg order Run returns evidence in, each value paired with
// the name its leg is recorded under when it produced none. The pairing is
// made here, once, because two parallel slices — one of files, one of names —
// let a leg added to one and not the other misattribute every later failure
// or index past the end. The witnessed-tests leg exists only when the
// consumer requested it, and its value is dropped otherwise; every other leg
// always reports, because a gate missing from an audit and a gate that passed
// look identical afterwards.
//
// Each leg also names the concerns it is called to answer. That is a statement
// about the CALL this file makes, not a table of what a module's tools happen
// to be: Run asks quality for lint (and for tests, unless the consumer owns
// test execution), asks the source scan for static analysis, secrets,
// dependencies and the inventory, and so on. The modules still declare the
// concern of every row they write; this list is read only when a leg wrote
// none. It names the concerns a leg always answers when it runs. Coverage is
// left out for that reason: a test leg reports it only when something was
// measured, so a leg that never ran cannot be said to have failed to.
//
// Generic so the order can be proven with plain values: the entry passes
// *dagger.File, the test passes strings.
func stage2Legs[T any](byoTest bool, quality, tests, security, licences, risk, intent T) []stage2Leg[T] {
	qualityConcerns := []Concern{ConcernLint, ConcernTests}
	if byoTest {
		// The consumer owns test execution, so quality runs lint only and
		// the witnessed-tests leg answers for tests.
		qualityConcerns = []Concern{ConcernLint}
	}
	legs := []stage2Leg[T]{{name: "quality", concerns: qualityConcerns, value: quality}}
	if byoTest {
		legs = append(legs, stage2Leg[T]{name: "witnessed tests", concerns: []Concern{ConcernTests}, value: tests})
	}
	return append(legs,
		stage2Leg[T]{name: "source security", concerns: []Concern{ConcernSAST, ConcernSecrets, ConcernSCA, ConcernSBOM}, value: security},
		stage2Leg[T]{name: "source licences", concerns: []Concern{ConcernLicenses}, value: licences},
		stage2Leg[T]{name: "risk", concerns: []Concern{ConcernIaC}, value: risk},
		stage2Leg[T]{name: "intent", concerns: []Concern{ConcernIntent}, value: intent},
	)
}

// unusableEvidence is the envelope a leg is recorded under when its module
// returned no evidence file at all: failed, outcome ERROR, with the leg named
// in errors[]. A failed module becomes failed evidence so the other legs'
// completed checks survive into the audit.
//
// It is filed under the concerns the leg was called to answer. Without them
// the row has no concern, the aggregator files it as unclassified, and every
// question the leg should have answered is listed as not answered — which is
// how a pipeline with no SAST leg reads. A source scan that crashed is not a
// pipeline without one, and a reader asking about SAST has to be told ERROR.
//
// One concern is declared on the envelope. Several are declared as one row
// each, because an envelope-wide concern over a leg that answers four would
// file the failure under one of them and leave the other three reading as
// absent. Every row repeats the same failure: it is one error, and it is the
// answer to each of those questions.
func unusableEvidence(name string, concerns []Concern, repo repoContext, now time.Time) envelope {
	e := envelope{
		SchemaVersion: evidenceSchemaVersion,
		ModuleName:    "stage-2",
		Stage:         "stage-2",
		Repo:          repo,
		Tool:          toolInfo{Name: name},
		TimestampUTC:  now,
		Passed:        false,
		Outcome:       OutcomeError,
		Errors:        []string{name + ": execution did not produce usable evidence; inspect the execution log"},
	}
	switch len(concerns) {
	case 0:
	case 1:
		e.Concern = concerns[0]
	default:
		for _, c := range concerns {
			e.Sources = append(e.Sources, SourceStatus{
				ModuleName:  e.ModuleName,
				Stage:       e.Stage,
				Tool:        name,
				Concern:     c,
				Passed:      false,
				Outcome:     OutcomeError,
				ErrorsCount: len(e.Errors),
				Errors:      e.Errors,
			})
		}
	}
	return e
}

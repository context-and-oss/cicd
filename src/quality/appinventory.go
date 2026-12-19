//go:build !unit_test

package main

import (
	"context"
	"dagger/quality/internal/dagger"
	"encoding/json"
	"fmt"
	"time"
)

// Inventory resolves dependencies from the selected app's Node or .NET roots.
// The workspace provides the package manager's lockfile and shared projects.
func (m *Quality) Inventory(ctx context.Context,
	src *dagger.Directory,
	appSource *dagger.Directory,
	language, commitSha, branch, repoUrl string,
	// +optional
	toolchainImage string,
	// +optional
	npmFeedUrl string,
	// +optional
	npmFeedRouting string,
	// +optional
	npmToken *dagger.Secret,
	// +optional
	nugetFeedUrl string,
	// +optional
	nugetToken *dagger.Secret,
) (*dagger.File, error) {
	start := time.Now()
	if language != "node" && language != "dotnet" {
		return nil, fmt.Errorf("inventory requires node or dotnet")
	}
	if err := validateNpmFeedRouting(npmFeedRouting, npmFeedUrl); err != nil {
		return nil, err
	}
	if err := validateFeedCredentials(npmFeedUrl, npmToken != nil, nugetFeedUrl, nugetToken != nil); err != nil {
		return nil, err
	}
	res, err := resolveTestToolchain(ctx, src, []languageType{languageType(language)}, toolchainImage)
	if err != nil {
		return nil, err
	}
	e := envelope{SchemaVersion: evidenceSchemaVersion, ModuleName: moduleName, Stage: moduleStage, Tool: toolInfo{Name: "inventory/" + language}, Concern: ConcernSBOM, Repo: repoContext{RepoURL: repoUrl, CommitSHA: commitSha, Branch: branch}, TimestampUTC: start.UTC(), Languages: []string{language}}
	files, err := appSource.Glob(ctx, "**")
	if err != nil {
		return nil, err
	}
	roots, err := inventoryRoots(files, language)
	if err == nil {
		clean := dag.Directory().WithDirectory(".", src, dagger.DirectoryWithDirectoryOpts{Exclude: []string{"**/node_modules", "**/obj", "**/bin"}})
		ctr := commandFeeds(ctx, commandBase(clean, res.Image, repoUrl), src, npmFeedUrl, npmFeedRouting, npmToken, nugetFeedUrl, nugetToken)
		err = resolveInventory(ctx, ctr, roots, language, &e)
	}
	e.Passed = err == nil
	e.Outcome = OutcomeClean
	if err != nil {
		e.Outcome = OutcomeError
		e.Errors = []string{err.Error()}
	}
	e.DurationMS = time.Since(start).Milliseconds()
	data, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return dag.Directory().WithNewFile("evidence.json", string(data)).File("evidence.json"), nil
}

const nodeInstall = `set -eu
if [ -f pnpm-lock.yaml ]; then
  manager=$(node -p 'require("./package.json").packageManager || ""')
  case "$manager" in pnpm@[0-9]*) ;; *) echo "set packageManager to a pinned pnpm version" >&2; exit 1 ;; esac
  npm install --global --ignore-scripts --no-audit "${manager%%+*}"
  pnpm install --frozen-lockfile --ignore-scripts --prod
elif [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then
  npm ci --omit=dev --ignore-scripts --no-audit
else
  echo "inventory requires a workspace npm or pnpm lockfile" >&2
  exit 1
fi`

func resolveInventory(ctx context.Context, ctr *dagger.Container, roots []string, lang string, e *envelope) error {
	args := []string{"sh", "-c", nugetInventory, "restore"}
	if lang == "node" {
		ctr = ctr.WithExec([]string{"sh", "-c", nodeInstall}).WithNewFile("/tmp/inventory.cjs", nodeInventory)
		args = []string{"node", "/tmp/inventory.cjs"}
	}
	raw, err := ctr.WithExec(append(args, roots...)).Stdout(ctx)
	if err != nil {
		return fmt.Errorf("%s inventory failed; check the selected projects, workspace lockfile, feeds and restore log", lang)
	}
	records, err := readInventory(raw, lang)
	if err != nil {
		return err
	}
	doc, n, missing, err := inventoryDocument(records, lang)
	if err != nil {
		return err
	}
	e.CycloneDXReport = doc
	e.Examined = &Examined{Unit: "inventory components", Count: n}
	if n == 0 {
		e.Warnings = append(e.Warnings, "Selected projects resolved no external packages.")
	}
	if missing > 0 {
		e.Warnings = append(e.Warnings, fmt.Sprintf("%d of %d components lack licence metadata; licence coverage is partial", missing, n))
	}
	return nil
}

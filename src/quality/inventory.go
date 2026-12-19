package main

import (
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"path"
	"sort"
	"strings"
)

//go:embed inventory.cjs
var nodeInventory string

// Only the app view chooses entry points. The full workspace is available to
// package managers for dependency resolution and never supplies extra roots.
func inventoryRoots(files []string, lang string) ([]string, error) {
	var roots []string
	for _, file := range files {
		if strings.HasSuffix(file, "/") {
			continue
		}
		dir := "/" + path.Dir(file) + "/"
		if strings.Contains(dir, "/node_modules/") || strings.Contains(dir, "/.git/") || (lang == "dotnet" && (strings.Contains(dir, "/obj/") || strings.Contains(dir, "/bin/"))) {
			continue
		}
		if (lang == "node" && path.Base(file) == "package.json") || (lang == "dotnet" && strings.HasSuffix(file, ".csproj")) {
			roots = append(roots, "./"+file)
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("no %s project manifest in source-paths; include the application project directory", lang)
	}
	sort.Strings(roots)
	return roots, nil
}

type inventoryRecord struct {
	Name    string `json:"name" xml:"metadata>id"`
	Version string `json:"version" xml:"metadata>version"`
	License string `json:"license" xml:"-"`
}

// Only the selected projects restore into this new packages directory. The
// runner's global cache can contain packages from unrelated projects.
const nugetInventory = `set -eu
dest=$(mktemp -d)
for project in "$@"; do
  dotnet restore "$project" --packages "$dest" --force -p:NuGetAudit=false >&2
done
find "$dest" -mindepth 3 -maxdepth 3 -name '*.nuspec' -type f -exec cat {} +`

func readInventory(raw, lang string) ([]inventoryRecord, error) {
	var records []inventoryRecord
	if lang == "node" {
		if err := json.Unmarshal([]byte(raw), &records); err != nil || records == nil {
			return nil, fmt.Errorf("invalid Node inventory output")
		}
		return records, nil
	}
	decoder := xml.NewDecoder(strings.NewReader(raw))
	for {
		tok, err := decoder.Token()
		if err == io.EOF {
			return records, nil
		}
		if err != nil {
			return nil, fmt.Errorf("invalid package metadata")
		}
		if data, ok := tok.(xml.CharData); ok && strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(data)), "\ufeff")) != "" {
			return nil, fmt.Errorf("unexpected text in NuGet metadata")
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local != "package" {
			return nil, fmt.Errorf("expected NuGet package metadata")
		}
		var pkg struct {
			inventoryRecord
			License struct {
				Type string `xml:"type,attr"`
				Text string `xml:",chardata"`
			} `xml:"metadata>license"`
		}
		if err := decoder.DecodeElement(&pkg, &start); err != nil {
			return nil, fmt.Errorf("incomplete package metadata")
		}
		// A filename alone says nothing about the licence inside it.
		if pkg.License.Type == "expression" {
			pkg.inventoryRecord.License = strings.TrimSpace(pkg.License.Text)
		}
		records = append(records, pkg.inventoryRecord)
	}
}

func inventoryDocument(records []inventoryRecord, lang string) (json.RawMessage, int, int, error) {
	components := make([]map[string]any, 0, len(records))
	seen := map[string]bool{}
	missing := 0
	for _, r := range records {
		if strings.TrimSpace(r.Name) == "" || strings.TrimSpace(r.Version) == "" {
			return nil, 0, 0, fmt.Errorf("component missing name or version")
		}
		component := map[string]any{"type": "library", "name": r.Name, "version": r.Version}
		name := "nuget/" + url.PathEscape(r.Name)
		if lang == "node" {
			name = "npm/" + url.PathEscape(r.Name)
			if group, pkg, scoped := strings.Cut(r.Name, "/"); scoped {
				if !strings.HasPrefix(group, "@") || pkg == "" || strings.Contains(pkg, "/") {
					return nil, 0, 0, fmt.Errorf("invalid npm package name")
				}
				component["group"], component["name"] = group, pkg
				name = "npm/%40" + url.PathEscape(group[1:]) + "/" + url.PathEscape(pkg)
			}
		}
		id := "pkg:" + name + "@" + url.QueryEscape(r.Version)
		if seen[id] {
			continue
		}
		seen[id] = true
		component["purl"], component["bom-ref"] = id, id
		if licence := strings.TrimSpace(r.License); licence != "" {
			component["licenses"] = []any{map[string]any{"license": map[string]string{"name": licence}}}
		} else {
			missing++
		}
		components = append(components, component)
	}
	sort.Slice(components, func(i, j int) bool { return components[i]["purl"].(string) < components[j]["purl"].(string) })
	doc, err := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "metadata": map[string]any{"component": map[string]string{"type": "application", "name": lang}}, "components": components})
	if err != nil {
		return nil, 0, 0, err
	}
	n, err := validateAppInventory(doc, lang)
	return doc, n, missing, err
}

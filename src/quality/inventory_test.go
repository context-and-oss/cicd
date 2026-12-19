package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

func TestInventoryEntryPoints(t *testing.T) {
	files := []string{"apps/b/package.json", "plugins/x.csproj", "apps/a/package.json", "plugins/obj/generated.csproj", "node_modules/transitive/package.json"}
	for lang, want := range map[string][]string{"node": {"./apps/a/package.json", "./apps/b/package.json"}, "dotnet": {"./plugins/x.csproj"}} {
		got, err := inventoryRoots(files, lang)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v %v", lang, got, err)
		}
		if _, err := inventoryRoots([]string{"README.md"}, lang); err == nil {
			t.Fatalf("no %s projects should fail", lang)
		}
	}
}

func TestInventoryNugetDeclarations(t *testing.T) {
	const preamble = "<?xml version=\"1.0\"?>"
	raw := preamble + `<package><metadata><id>Shared</id><version>1.2</version><license type="expression">MIT</license></metadata></package>` +
		"\n\ufeff" + preamble + `<package><metadata><id>Local</id><version>1.0</version><license type="file">COPYING</license></metadata></package>`
	records, err := readInventory(raw, "dotnet")
	if err != nil || len(records) != 2 || records[0].License != "MIT" || records[1].License != "" {
		t.Fatalf("records %v: %v", records, err)
	}
	doc, n, missing, err := inventoryDocument(records, "dotnet")
	if err != nil || n != 2 || missing != 1 || bytes.Contains(doc, []byte("COPYING")) {
		t.Fatalf("doc %s: %v", doc, err)
	}
	for _, bad := range []string{"<package>", "log", "<unexpected/>"} {
		if _, err := readInventory(bad, "dotnet"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestInventoryComponentIdentity(t *testing.T) {
	a := inventoryRecord{Name: "@example/tool", Version: "1.0.0", License: "MIT"}
	b := inventoryRecord{Name: "tool", Version: "2.0.0"}
	doc, n, missing, err := inventoryDocument([]inventoryRecord{a, b, a}, "node")
	if err != nil || n != 2 || missing != 1 || !bytes.Contains(doc, []byte("pkg:npm/%40example/tool@1.0.0")) {
		t.Fatalf("doc %s: %v", doc, err)
	}
	other, _, _, err := inventoryDocument([]inventoryRecord{b, a}, "node")
	if err != nil || !bytes.Equal(doc, other) {
		t.Fatal("output depends on input order")
	}
	if _, _, _, err := inventoryDocument([]inventoryRecord{{Name: "incomplete"}}, "node"); err == nil {
		t.Fatal("version missing")
	}
	if _, err := readInventory("null", "node"); err == nil {
		t.Fatal("accepted null output")
	}
}

func TestInventoryWalksOnlySelectedProductionEdges(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("inventory.cjs", nodeInventory)
	write("apps/a/package.json", `{"dependencies":{"shared":"*"},"devDependencies":{"dev":"*"},"optionalDependencies":{"optional":"*"}}`)
	write("apps/b/package.json", `{"dependencies":{"other":"*"}}`)
	write("packages/shared/package.json", `{"dependencies":{"lib":"*"}}`)
	write("node_modules/other/package.json", `{"name":"other","version":"1"}`)
	write("node_modules/dev/package.json", `{"name":"dev","version":"1"}`)
	if err := os.Symlink("../packages/shared", filepath.Join(root, "node_modules/shared")); err != nil {
		t.Fatal(err)
	}
	run := func() ([]byte, error) {
		cmd := exec.Command("node", "inventory.cjs", "apps/a/package.json")
		cmd.Dir = root
		return cmd.CombinedOutput()
	}
	if raw, err := run(); err == nil {
		t.Fatalf("missing production dependency accepted: %s", raw)
	}
	write("node_modules/lib/package.json", `{"name":"lib","version":"1","license":"MIT","dependencies":{"lib":"*"}}`)
	raw, err := run()
	if err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	records, err := readInventory(string(raw), "node")
	if err != nil || len(records) != 1 || records[0].Name != "lib" || records[0].License != "MIT" {
		t.Fatalf("records %v: %v", records, err)
	}
}

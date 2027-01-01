//go:build unit_test

package main

import (
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Exercise the real MSBuild import without installing a JavaScript SDK or
// contacting a package registry. A referenced web project can opt out of
// building its assets while the SDK still defaults its npm install to true.
func TestRoslynReferencedWebProject(t *testing.T) {
	dotnet, err := exec.LookPath("dotnet")
	if err != nil {
		t.Skip("requires a local .NET SDK")
	}
	dir := t.TempDir()
	t.Setenv("DOTNET_CLI_HOME", dir)
	t.Setenv("DOTNET_NOLOGO", "1")
	t.Setenv("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
	t.Setenv("DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE", "1")
	targets := filepath.Join(dir, "scan.targets")
	if err := os.WriteFile(targets, []byte(roslynTargets), 0o600); err != nil {
		t.Fatal(err)
	}
	const project = `<Project>
  <PropertyGroup>
    <ShouldRunNpmInstall>true</ShouldRunNpmInstall>
    <ShouldRunBuildScript>%s</ShouldRunBuildScript>
  </PropertyGroup>
  <Import Project="$(MSBuildToolsPath)/Microsoft.Common.targets" />
  <Target Name="Verify">
    <Error Condition="'$(ShouldRunNpmInstall)' != '%s'" Text="Unexpected install flag: $(ShouldRunNpmInstall)" />
    <Error Condition="'$(ShouldRunBuildScript)' != '%s'" Text="Build preference changed" />
  </Target>
</Project>`
	for _, tc := range []struct{ file, build, install string }{
		{"Disabled.esproj", "false", "false"},
		{"Enabled.esproj", "true", "true"},
		{"Unspecified.esproj", "", "true"},
		{"Library.csproj", "false", "true"},
		{"Library.vbproj", "false", "true"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			xml := fmt.Sprintf(project, tc.build, tc.install, tc.build)
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(xml), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(dotnet, "msbuild", tc.file, "-t:Verify", "-nodeReuse:false", "-p:CustomAfterMicrosoftCommonTargets="+targets)
			cmd.Dir = dir
			if data, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("evaluate project: %v\n%s", err, data)
			}
		})
	}
}

// A successful compile alone cannot show whether conditional files were
// included. Compare actual compiler inputs on two independent, clean trees.
func TestRoslynTraversalMatchesDirectBuild(t *testing.T) {
	dotnet, err := exec.LookPath("dotnet")
	if err != nil {
		t.Skip("requires a local .NET SDK")
	}
	dir := t.TempDir()
	t.Setenv("DOTNET_CLI_HOME", dir)
	t.Setenv("DOTNET_NOLOGO", "1")
	t.Setenv("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
	t.Setenv("DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE", "1")
	t.Setenv("NUGET_PACKAGES", filepath.Join(dir, "packages"))
	version := exec.Command(dotnet, "--version")
	version.Dir = dir
	raw, err := version.Output()
	if err != nil {
		t.Skipf("requires an installed .NET SDK: %v", err)
	}
	major, _, _ := strings.Cut(string(raw), ".")
	if n, err := strconv.Atoi(major); err != nil || n < 8 {
		t.Skipf("requires .NET SDK 8 or later, found %q", raw)
	}
	write := func(name, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "NuGet.Config"), `<configuration><packageSources><clear /></packageSources></configuration>`)
	const project = `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net%s.0</TargetFramework>
    <Configuration>Release</Configuration>
    <Platform>x64</Platform>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="Common.cs" />
    <Compile Include="Extra.cs" Condition="'$(Configuration)|$(Platform)' == 'Release|x64'" />
  </ItemGroup>
  <Target Name="RecordInputs" BeforeTargets="CoreCompile">
    <PropertyGroup><Sources>@(Compile, ',')</Sources></PropertyGroup>
    <WriteLinesToFile File="inputs.txt" Lines="$(Configuration)|$(Platform)|$(Sources)" Overwrite="true" />
  </Target>
</Project>`
	const entry = "app/App.csproj"
	build := func(mode string) string {
		t.Helper()
		root := filepath.Join(dir, mode, "src")
		write(filepath.Join(root, entry), fmt.Sprintf(project, major))
		write(filepath.Join(root, "app", "Common.cs"), "class Common {}")
		write(filepath.Join(root, "app", "Extra.cs"), "class Extra {}")
		path := filepath.Join(root, entry)
		if mode == "combined" {
			doc, unlisted := roslynTraversal([]string{entry})
			if len(unlisted) > 0 {
				t.Fatal(unlisted)
			}
			path = filepath.Join(dir, mode, filepath.Base(roslynTraversalPath))
			write(path, strings.ReplaceAll(doc, roslynMount+"/", html.EscapeString(filepath.ToSlash(root))+"/"))
		}
		cmd := exec.Command(dotnet, "build", path, "-m:2", "-nodeReuse:false", "-p:UseSharedCompilation=false",
			"-p:EnableNETAnalyzers=false", "-p:RunAnalyzers=false", "-p:NuGetAudit=false")
		cmd.Dir = root
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s build: %v\n%s", mode, err, data)
		}
		data, err := os.ReadFile(filepath.Join(root, "app", "inputs.txt"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %s", mode, data)
		return strings.TrimSpace(string(data))
	}
	direct := build("direct")
	if !strings.HasPrefix(direct, "Release|x64|Common.cs,Extra.cs") {
		t.Fatalf("fixture did not exercise conditional compilation: %q", direct)
	}
	if combined := build("combined"); combined != direct {
		t.Fatalf("combined inputs %q differ from direct inputs %q", combined, direct)
	}
}

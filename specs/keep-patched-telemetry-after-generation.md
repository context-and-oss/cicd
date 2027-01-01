# Keep the patched telemetry dependencies after SDK generation

The self-check needs the versions that a Dagger build actually uses. Changing
only the Go manifests fails because Dagger 0.x restores four older log
overrides during generation. A fresh runtime then encounters an import cycle
when the updated OpenTelemetry core meets the old log package.

## Change

Run the modules with Dagger 1.0.1 and build their generated Go packages with
Go 1.27. Keep the existing module API target. Dagger 1 reserves the flag
`--profile`, so direct CLI callers pass the application configuration
label as `--app-profile`. Preserve the workflow input and evidence field
named `profile`. No application configuration is changed by this label.
The new generator preserves the OpenTelemetry 1.48.0 requirements and the
0.24.0 HTTP log exporter. The adapter now links only the base trace exporter.
Its upstream manifest still requests three older gRPC transports. Block
those specific versions in Go's module selection until the adapter updates
them. No application package imports them. Remove the four old telemetry
acceptances from both self-checks and retain the MEDIUM threshold.

Go 1.27 emits version 5 export data. The previous linter could only read
through version 4, so it failed while importing the standard library.
Use golangci-lint 2.16.0 in the internal job, module job and quality image.

## Generation boundary

A checkout contains multiple modules below the root. A workspace-wide
generation command can report success here with zero generators. Instead,
ask Dagger for the selected module's generated changeset and export it
relative to the module source context. Stop if the context lookup fails,
points outside the module's ancestors, or either generated entry point is
missing. Only transient module fetch failures should be retried.

## Verification

For each declared module, generate the SDK twice and compare the manifests,
checksums and local workspace after each pass. Build and vet the module
with its own dependency graph. Check the effective module versions and
the packages linked by the build. Exercise the version and checksum
checks in both installer formats, the empty export and retry cases, the
module tests, and both self-checks on their normal triggers.

## Upgrade

The reusable workflows install the required CLI. Direct module users
should update their CLI and engine together before changing the module
pin. Contributors can use `make develop-all` or the per-module wrapper.
The earlier release line remains available to callers on Dagger 0.x.

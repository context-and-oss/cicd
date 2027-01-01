# Keep the compiler reachable when the web build is disabled

A .NET project can reference a JavaScript project whose build script is
disabled. The JavaScript SDK can still start an npm install. Because the
analysis image has the .NET SDK alone, that step can stop the build before
the compiler writes a log for the referencing project.

The Roslyn import in `src/security/roslyn.go` disables the SDK's automatic
npm install only in a JavaScript project that explicitly disables its build
script. The project reference remains in the graph. The same import runs
in the combined build and direct retries. Application builds use their
original settings.

The MSBuild checks in `src/security/roslynbuild_test.go` cover an inactive
web build, active and unspecified web builds, and C# and Visual Basic
projects. A missing compiler log still leaves a project unanalysed.

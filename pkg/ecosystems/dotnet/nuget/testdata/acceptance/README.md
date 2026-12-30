# .NET acceptance fixtures

Each directory is a scannable .NET project — one manifest and one golden dep graph per target
framework. `acceptance_test.go` runs the plugin over the directory and diffs the result against
the goldens.

Nothing here needs a .NET SDK or `nuget`. The resolver only reads what a restore leaves behind,
so the fixtures are committed and the suite runs in the normal `test` job.

Fixtures are scanned with `--all-projects`, because that is the one mode that reaches every
manifest: the CLI does not detect a `project.json` by scanning a directory, only by walking one.
Which manifest a bare scan picks is a discovery question, and is pinned by
`TestPlugin_RootDirOnly_ManifestPrecedence` rather than by a golden.

## Packages folders

A fixture with a `packages/` directory is scanned with `--packages-folder` pointing at it. The
derived default is the manifest's grandparent, which here would be `testdata/acceptance` itself.

Its `.nuspec` files are committed as plain XML; the test zips each one into the `.nupkg` that
`nuget restore` would have written, in a temp directory. A reviewer can read what a fixture
claims, and changing it is a diff rather than a new binary. A package directory with no `.nuspec`
is still enough to override a version.

## Golden files

One per target framework, named `expected-<targetRuntime>.json` — always, including for a
single-framework project. The runtime is not part of the dep graph, so the filename is what pins
it: with a bare `expected.json`, a resolver reporting the raw `targets` key
(`.NETStandard,Version=v2.1`) instead of the moniker the project declared (`netstandard2.1`) would
leave every golden untouched.

Regenerate after an intentional parser change, then read the diff before committing it:

```
go test ./pkg/ecosystems/dotnet/nuget/... -run TestAcceptance -update
```

## The cases

| Case | What it pins down |
| --- | --- |
| `net8-no-dependencies` | No `projectFileDependencyGroups` at all — a root-only graph, not an error. |
| `net-multi-target` | One graph per framework, each resolving a different version of the same package. `net7.0/linux-x64` is written *before* `net7.0` so the exact-match preference is load-bearing. |
| `netcoreapp-long-moniker` | `project.frameworks` says `netcoreapp1.1`, `targets` says `.NETCoreApp,Version=v1.1`. Neither is a prefix of the other, so this exercises the sole-key fallback — which only applies because there is exactly one target. The multi-target case, where there is no safe guess, is a unit test (`TestProjectAssets_MatchTargetsKey`) because it produces no graph to golden. |
| `netstandard-remap` | `netstandard2.1` → `.NETStandard,Version=v2.1`, the one mapping derived rather than looked up. |
| `project-reference` | A `type: "project"` entry becomes an ordinary node, and its own dependency is shared with the root. |
| `pinned-and-case-insensitive` | Declared names differ in case from the `targets` keys; the resolved version wins over a lower declared minimum; a framework reference absent from `targets` is skipped rather than fatal. |
| `sdk-injected-packages` | A `PublishAot` project, in the shape SDK 8.0.409 writes: the two compiler packs are `autoReferenced` and resolve to a `.props` file apiece, so they are left out of the graph while the package the project declared stays. The `autoReferenced` packages that *are* reported — `NETStandard.Library`, `Microsoft.NETFramework.ReferenceAssemblies` — are unit tests, since each needs its own target framework. |
| `net11-analyzer-assets` | `RestoreEnableAnalyzerAssets` adds an `analyzers` section to a package's `targets` entry. `StyleCop.Analyzers` has nothing else, and is still reported because the project declared it. |
| `assets-v4-multi-target` | SDK 11 writes version 4 of the file, which keys `targets` by alias: `netstandard2.0`, not `.NETStandard,Version=v2.0`. Each framework declares its own package or version, so reading another framework's section changes a golden. |
| `cycle-and-diamond` | A diamond yields one node with two parents; a cycle yields a `…:pruned` leaf; a `runtime.native.*` package is filtered out. |
| `sibling-order-decides-pruning` | `Top` declares `Zeta` before `Alpha`, and `Zeta` also depends on `Alpha`. In document order `Zeta → Alpha` is a real edge; walk the siblings in any other order and it becomes `Alpha@1.0.0:pruned` instead. This is the only fixture that fails if the resolver stops preserving document order — real NuGet output writes dependency keys already sorted, so no fixture taken from a real project can catch that regression. |
| `packages-config-flat` | A .NET Framework project that was never restored: no `packages/` folder, no `.csproj`. Every package is a direct dependency of the root, and the runtime comes from the lowest `targetFramework` attribute — `net40`, not the `net45` that appears first. |
| `packages-config-with-packages` | The same shape restored. `jQuery` is declared as `1.9.1` and installed as `3.2.1`, so the installed version is reported; `WebActivator@1.5.1` is named by no manifest at all and reaches the graph only through `Swagger.Net`'s `.nuspec`. |
| `project-json-with-csproj` | A pre-RTM .NET Core project. Its dependencies are spread across a top-level block and a per-framework one, and the runtime comes from the `.csproj` — `v4.6.1`, the spelling a non-SDK project file uses. |

`net8-no-dependencies` is real restore output from `snyk/cli` (`test/fixtures/nuget-app`).
`net11-analyzer-assets` and `assets-v4-multi-target` are SDK 11.0.100 restore output, cut down to
the fields the resolver reads. The rest are hand-written to stay small enough to read. Breadth over a real project is covered by
`testdata/parity`, which diffs against `snyk-nuget-plugin`'s own output rather than a
snapshot of ours.

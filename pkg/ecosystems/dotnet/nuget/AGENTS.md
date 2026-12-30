# AGENTS.md — .NET (nuget) plugin

Scoped rules for the .NET/nuget ecosystem plugin. The repo-wide rules in the root [`AGENTS.md`](../../../../AGENTS.md) still apply.

## Hard rules

- **Project identity must set `Identity.TargetRuntime`** (the disambiguating field for multi-framework projects) and propagate it to workflow metadata. Construct identity through the constructor that requires the runtime so it cannot be silently dropped. See [`plugin.go`](plugin.go).
- **There are two identity conventions, and both must stay.** The default (project file as target file, directory name) is what SCM imports depend on. `DotnetOptions.CLIProjectIdentity`, set by the CLI entry points, reproduces the legacy CLI (manifest as target file, scanned directory's name). A change to either target file or root name gives every project already monitored under that convention a duplicate. The legacy CLI names projects after the scan root and reports `--file` exactly as given, so neither is resolved first. `TestPlugin_ProjectIdentity` and the `TestPlugin_CLIIdentity*` tests pin both, with expectations taken from the legacy CLI's output.

The repo-wide TS-plugin parity rule in the root `AGENTS.md` applies here too — the upstream reference is `snyk-nuget-plugin`.

## Sanctioned divergences from `snyk-nuget-plugin`

- **Build tooling the SDK injected is left out of the graph.** A reference is dropped only when NuGet flagged it `autoReferenced` in `project.assets.json` *and* the package it resolved to carries `build` assets with no `compile` or `runtime` ones. That is `Microsoft.DotNet.ILCompiler` and `Microsoft.NET.ILLink.Tasks`, whose versions come from whichever SDK ran the restore, so reporting them moves a graph that nobody changed. Upstream reports them; do not restore parity here without a new decision.
- **XML element and attribute names are matched case-insensitively.** `decodeXML` in [`xml.go`](xml.go) lowercases names as it reads, so `<targetframework>` in a .csproj, `Version=` in a packages.config or `<Dependency ID=…>` in a .nuspec are all read. Upstream's xml2js is case-sensitive. MSBuild and NuGet tooling are not, and a lookup that misses because of case silently drops data. Struct tags for anything decoded through `decodeXML` must therefore be lowercase. The `.csproj` file extension and project.json keys remain case-sensitive, as upstream's are.
- **Package ids are matched case-insensitively on the packages.config / project.json path.** NuGet ids are, and snyk-nuget-plugin 4.5.7 ([#311](https://github.com/snyk/snyk-nuget-plugin/pull/311)) does the same, so this is parity rather than a divergence; do not go back to exact matching. `packageSet` in [`manifests.go`](manifests.go) is indexed by lowercased id and keeps one canonical casing per package: the first declaration wins, and a differently cased packages-folder entry replaces the manifest's, casing and version. `buildFrameworkDepGraph` looks nuspec children up the same way, so a nuspec's `jquery` resolves to an installed `jQuery` instead of adding a second node. An id that is not installed still gets a node under the name the nuspec used. Matching exactly leaves a vulnerable package with no dependency path, which crashes the CLI. The project.assets.json path folds case separately, in `assets.go`. The "project.json keys remain case-sensitive" note above is about the JSON keys, not package ids.
- **The flag alone is not the test.** `NETStandard.Library` and `Microsoft.NETFramework.ReferenceAssemblies` are `autoReferenced` too and must stay in the graph. Their versions are fixed by the target framework, not the SDK. See `sdkInjected` and `buildOnly` in [`assets.go`](assets.go), and mind the `_._` placeholder noted there.

## Not supported

- **File-based apps** (`dotnet run app.cs`, with `#:package` directives). They have no project file, and the SDK writes their `project.assets.json` to a per-user directory outside the repository, so discovery never sees one. Converting the app with `dotnet project convert` gives it a project this resolver can read.
- **Solution filters** (`.slnf`) as a target file. Projects are found by their own restore output, so scan the directory instead.

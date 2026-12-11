package nuget

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/discovery"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/scatest"
)

// recordingLogger captures logged messages so tests can assert on what the
// resolver reported without depending on a real logger backend.
type recordingLogger struct {
	info  []string
	debug []string
	errs  []string
}

func (r *recordingLogger) Info(_ context.Context, msg string, _ ...logger.Field) {
	r.info = append(r.info, msg)
}

func (r *recordingLogger) Debug(_ context.Context, msg string, _ ...logger.Field) {
	r.debug = append(r.debug, msg)
}

func (r *recordingLogger) Error(_ context.Context, msg string, _ ...logger.Field) {
	r.errs = append(r.errs, msg)
}

var _ logger.Logger = (*recordingLogger)(nil)

// writeFiles creates each named file (with intermediate directories) inside a
// fresh temp dir and returns that dir. Manifests and .csproj files get
// resolvable content; anything else is created empty.
func writeFiles(t *testing.T, names ...string) string {
	t.Helper()

	dir := t.TempDir()

	for _, name := range names {
		write(t, dir, name, fixtureContent(name))
	}

	return dir
}

// fixtureContent gives a fixture file whatever content makes it resolvable, so
// a test naming a file gets a real project rather than an empty one.
func fixtureContent(name string) string {
	switch base := filepath.Base(name); {
	case base == projectAssetsFile:
		return singleTargetAssets
	case base == packagesConfigFile:
		return packagesConfigManifest
	case base == projectJSONFile:
		return projectJSONManifest
	case filepath.Ext(base) == csprojExt:
		return csprojNet45
	default:
		return ""
	}
}

// write creates one file under dir, making any parent directories it needs.
func write(t *testing.T, dir, name, content string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	return path
}

// relPaths returns the target file of every result, for order-independent comparison.
func relPaths(t *testing.T, results []ecosystems.SCAResult) []string {
	t.Helper()

	paths := make([]string, len(results))
	for i, r := range results {
		paths[i] = r.ProjectDescriptor.GetTargetFile()
	}

	return paths
}

// runtimes returns the target runtime of every result.
func runtimes(t *testing.T, results []ecosystems.SCAResult) []string {
	t.Helper()

	found := make([]string, len(results))
	for i, r := range results {
		require.NotNil(t, r.ProjectDescriptor.Identity.TargetRuntime, "result %d has no target runtime", i)
		found[i] = *r.ProjectDescriptor.Identity.TargetRuntime
	}

	return found
}

func TestPlugin_GetName(t *testing.T) {
	assert.Equal(t, "dotnet", Plugin{}.GetName())
}

func TestPlugin_RootDirOnly(t *testing.T) {
	dir := writeFiles(t, projectAssetsFile, "nested/"+projectAssetsFile)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1, "without --all-projects only the scanned root is inspected")

	result := results[0]
	require.NoError(t, result.Error)
	require.NotNil(t, result.DepGraph)
	assert.Equal(t, projectAssetsFile, result.ProjectDescriptor.GetTargetFile())
	assert.Equal(t, filepath.Base(dir), result.ProjectDescriptor.Identity.RootComponentName)
	assert.Equal(t, pkgManager, result.ProjectDescriptor.Identity.ProjectType)

	// The target framework comes from the assets file rather than a placeholder.
	require.NotNil(t, result.ProjectDescriptor.Identity.TargetRuntime)
	assert.Equal(t, "net8.0", *result.ProjectDescriptor.Identity.TargetRuntime)

	require.NotNil(t, result.ResolverMetadata)
	assert.Equal(t, PluginName, result.ResolverMetadata.PluginName)
	assert.Equal(t, projectAssetsFile, result.ResolverMetadata.NormalisedTargetFile)
}

// Restore output lives in obj/, and detect.ts allows that path explicitly, so a
// default scan of an SDK-style project must still find it.
func TestPlugin_RootDirOnly_FindsProjectAssetsInObj(t *testing.T) {
	dir := writeFiles(t, filepath.Join(objDir, projectAssetsFile))

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, filepath.Join(objDir, projectAssetsFile), results[0].ProjectDescriptor.GetTargetFile())
	assert.Equal(t, filepath.Base(dir), results[0].ProjectDescriptor.Identity.RootComponentName)
}

// Project files are not discoverable target files: snyk-nuget-plugin reads them
// internally, but the CLI keys discovery on restore output and config files.
func TestPlugin_ProjectFilesAreNotTargetFiles(t *testing.T) {
	dir := writeFiles(t, "MyApp.csproj", "MyApp.vbproj", "MyApp.fsproj", "MySolution.sln")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithAllProjects(true))
	require.NoError(t, err)
	assert.Empty(t, results)
}

// A packages.config resolves without a .csproj: NuGet writes a targetFramework
// onto every entry it installs, and that is enough to name a runtime.
func TestPlugin_PackagesConfigResolves(t *testing.T) {
	dir := writeFiles(t, packagesConfigFile)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1, "these manifests record one dependency set, so there is one result")

	result := results[0]
	require.NoError(t, result.Error)
	require.NotNil(t, result.DepGraph)
	assert.Equal(t, packagesConfigFile, result.ProjectDescriptor.GetTargetFile())
	assert.Equal(t, filepath.Base(dir), result.ProjectDescriptor.Identity.RootComponentName)
	assert.Equal(t, pkgManager, result.ProjectDescriptor.Identity.ProjectType)
	assert.Equal(t, []string{"net45"}, runtimes(t, results))

	// Resolving it means claiming it, which is what stops the legacy resolver
	// reporting the same project a second time.
	assert.Equal(t, []string{packagesConfigFile}, result.ProcessedFiles)

	assert.ElementsMatch(t,
		[]string{result.DepGraph.GetRootPkg().ID, "Newtonsoft.Json@10.0.3", "jQuery@3.2.1"},
		pkgIDs(result.DepGraph.Pkgs))
}

// The legacy resolver reports a packages.config under the project file beside
// it, so the result must too, or the project is stored a second time.
func TestPlugin_PackagesConfigIsReportedUnderTheProjectFileBesideIt(t *testing.T) {
	dir := writeFiles(t, packagesConfigFile, "App.csproj")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	result := results[0]
	require.NoError(t, result.Error)
	assert.Equal(t, "App.csproj", result.ProjectDescriptor.GetTargetFile())
	assert.Equal(t, []string{"App.csproj", packagesConfigFile}, result.ProcessedFiles)
}

func TestPlugin_ProjectJSONResolves(t *testing.T) {
	dir := writeFiles(t, projectJSONFile, "App.csproj")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithAllProjects(true))
	require.NoError(t, err)
	require.Len(t, results, 1)

	result := results[0]
	require.NoError(t, result.Error)
	assert.Equal(t, projectJSONFile, result.ProjectDescriptor.GetTargetFile())
	assert.Equal(t, []string{"net45"}, runtimes(t, results), "the runtime comes from the .csproj")
	assert.Equal(t, []string{"App.csproj", projectJSONFile}, result.ProcessedFiles,
		"the .csproj beside it is claimed too, so the legacy resolver does not report it again")

	assert.ElementsMatch(t,
		[]string{result.DepGraph.GetRootPkg().ID, "Newtonsoft.Json@8.0.3", "RouteMagic@1.3"},
		pkgIDs(result.DepGraph.Pkgs))
}

// The CLI lists project.json in AUTO_DETECTABLE_FILES but not DETECTABLE_FILES,
// so a bare scan of a directory holding only one reports no supported target
// file. Picking it up here would be new behavior rather than preserved
// behavior, so it stays reachable only through --all-projects and --file.
func TestPlugin_ProjectJSONIsNotFoundByABareScan(t *testing.T) {
	dir := writeFiles(t, projectJSONFile, "App.csproj")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	assert.Empty(t, results)

	results, err = scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithTargetFile(projectJSONFile))
	require.NoError(t, err)
	assert.Len(t, results, 1, "--file names it explicitly, which the CLI does support")
}

// A directory holding several manifests is one project, not several. The CLI
// picks the first hit in DETECTABLE_FILES order, and a scan without
// --all-projects still emits every result a plugin produces — so returning all
// three would turn one project into three.
func TestPlugin_RootDirOnly_ManifestPrecedence(t *testing.T) {
	tests := []struct {
		name    string
		present []string
		want    string
	}{
		{
			name:    "restore output outranks the manifests beside it",
			present: []string{objDir + "/" + projectAssetsFile, projectAssetsFile, packagesConfigFile, projectJSONFile},
			want:    filepath.Join(objDir, projectAssetsFile),
		},
		{
			name:    "a root-level assets file outranks packages.config",
			present: []string{projectAssetsFile, packagesConfigFile, projectJSONFile},
			want:    projectAssetsFile,
		},
		{
			// snyk/cli's own nuget-app fixture is this shape.
			name:    "packages.config outranks project.json",
			present: []string{packagesConfigFile, projectJSONFile, "App.csproj"},
			want:    "App.csproj",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := writeFiles(t, test.present...)

			results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
			require.NoError(t, err)
			require.Len(t, results, 1)
			assert.Equal(t, test.want, results[0].ProjectDescriptor.GetTargetFile())
		})
	}
}

// --all-projects has no such precedence: every manifest is its own project,
// which is what the CLI reports too.
func TestPlugin_AllProjects_ReportsEveryManifestInADirectory(t *testing.T) {
	dir := writeFiles(t, packagesConfigFile, projectJSONFile, "App.csproj")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithAllProjects(true))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"App.csproj", projectJSONFile}, relPaths(t, results))
}

// Nothing in a project.json names a framework, so without a .csproj there is no
// runtime to report the project under. Guessing one would misreport which
// .nuspec dependency groups apply, so the project goes to the legacy resolver
// instead — which fails on it exactly as it does today.
func TestPlugin_ManifestWithNoTargetFrameworkIsLeftToLegacy(t *testing.T) {
	dir := writeFiles(t, projectJSONFile)

	log := &recordingLogger{}
	results, err := scatest.Run(context.Background(), Plugin{}, log, dir,
		ecosystems.NewPluginOptions().WithAllProjects(true))

	require.NoError(t, err, "one unresolvable project must not end a scan of many")
	assert.Empty(t, results)
	assert.NotEmpty(t, log.errs, "the reason is logged, not swallowed")
}

func TestPlugin_UnreadableManifestIsLeftToLegacy(t *testing.T) {
	tests := map[string]string{
		packagesConfigFile: `<configuration><package id="X" version="1.0" /></configuration>`,
		// Truncated rather than belonging to another ecosystem: this one is a
		// real failure, and TestPlugin_OtherEcosystemsAreNotLoggedAsErrors
		// covers the file that was simply never ours.
		projectJSONFile: `{"dependencies": {"A": `,
	}

	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, name, content)
			write(t, dir, "App.csproj", csprojNet45)

			log := &recordingLogger{}
			results, err := scatest.Run(context.Background(), Plugin{}, log, dir,
				ecosystems.NewPluginOptions().WithAllProjects(true))

			require.NoError(t, err)
			assert.Empty(t, results, "claiming a manifest we could not read would hide it from the resolver that can")
			assert.NotEmpty(t, log.errs)
		})
	}
}

func TestPlugin_DepGraphShape(t *testing.T) {
	dir := writeFiles(t, projectAssetsFile)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	graph := results[0].DepGraph
	require.NotNil(t, graph)
	assert.Equal(t, pkgManager, graph.PkgManager.Name)
	assert.Equal(t, filepath.Base(dir), graph.GetRootPkg().Info.Name)
	assert.Equal(t, "1.2.3", graph.GetRootPkg().Info.Version, "the root version comes from project.version")

	assert.ElementsMatch(t,
		[]string{graph.GetRootPkg().ID, "Newtonsoft.Json@13.0.3", "System.Buffers@4.5.1"},
		pkgIDs(graph.Pkgs))
}

// Real resolution means claiming the file, which is what stops the legacy
// resolver reporting the same project a second time.
func TestPlugin_ClaimsProcessedFiles(t *testing.T) {
	dir := writeFiles(t, filepath.Join(objDir, projectAssetsFile))

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.Equal(t, []string{filepath.Join(objDir, projectAssetsFile)}, results[0].ProcessedFiles)
	assert.Equal(t, filepath.Join(objDir, projectAssetsFile), results[0].ProjectDescriptor.GetTargetFile(),
		"with no .csproj to name it, the project falls back to the assets file")
}

// An SDK-style project is reported under its .csproj, so that file has to be
// claimed. Claiming only the assets file under obj/ excludes nothing, and the
// project comes back twice.
func TestPlugin_ClaimsTheProjectFileBesideTheAssetsFile(t *testing.T) {
	dir := writeFiles(t, filepath.Join(objDir, projectAssetsFile), "App.csproj")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.Equal(t, []string{"App.csproj", filepath.Join(objDir, projectAssetsFile)}, results[0].ProcessedFiles)
	assert.Equal(t, "App.csproj", results[0].ProjectDescriptor.GetTargetFile(),
		"the project is identified by its .csproj, not by the restore output under obj/")
}

// The .csproj sits beside the project, not beside the assets file it is found
// through, so a nested project claims a path one directory up from obj/.
func TestPlugin_ClaimsTheProjectFileOfANestedProject(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, filepath.Join("src", "Api", objDir, projectAssetsFile), singleTargetAssets)
	write(t, dir, filepath.Join("src", "Api", "Api.csproj"), "<Project></Project>")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithAllProjects(true))
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.Equal(t, []string{
		filepath.Join("src", "Api", "Api.csproj"),
		filepath.Join("src", "Api", objDir, projectAssetsFile),
	}, results[0].ProcessedFiles)
	assert.Equal(t, filepath.Join("src", "Api", "Api.csproj"), results[0].ProjectDescriptor.GetTargetFile())
}

// An F# project restores exactly as a C# one does and is reported under its
// .fsproj, so it is named and claimed the same way. Naming it after its restore
// output instead would leave it claimed by nothing.
func TestPlugin_NamesAnFsprojProjectByItsProjectFile(t *testing.T) {
	dir := writeFiles(t, filepath.Join(objDir, projectAssetsFile), "Lib.fsproj")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.Equal(t, "Lib.fsproj", results[0].ProjectDescriptor.GetTargetFile())
	assert.Equal(t, []string{"Lib.fsproj", filepath.Join(objDir, projectAssetsFile)}, results[0].ProcessedFiles)
}

// A project can target several frameworks, and each resolves to its own
// dependency set. The results are distinguished only by target runtime.
func TestPlugin_MultiTargetEmitsOneResultPerFramework(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, filepath.Join(objDir, projectAssetsFile), multiTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 2)

	assert.Equal(t, []string{"net6.0", "net8.0"}, runtimes(t, results),
		"frameworks are reported in the order the assets file declares them")

	for _, result := range results {
		require.NoError(t, result.Error)
		assert.Equal(t, filepath.Join(objDir, projectAssetsFile), result.ProjectDescriptor.GetTargetFile())
		assert.Equal(t, filepath.Base(dir), result.ProjectDescriptor.Identity.RootComponentName)
	}

	assert.Contains(t, pkgIDs(results[0].DepGraph.Pkgs), "Newtonsoft.Json@13.0.1")
	assert.Contains(t, pkgIDs(results[1].DepGraph.Pkgs), "Newtonsoft.Json@13.0.3")
}

// An assets file this resolver cannot use is left to the legacy resolver: no
// result and no claim, so the project is still scanned by something. Emitting an
// error result instead would fail the whole scan under the dep-graph workflow
// and discard every other plugin's graphs under the orchestrator.
func TestPlugin_UnusableAssetsFileIsLeftToLegacy(t *testing.T) {
	tests := map[string]string{
		"not json":           `{ not json`,
		"no project section": `{"version":3,"targets":{"net8.0":{}}}`,
		"no frameworks":      `{"version":3,"targets":{"net8.0":{}},"project":{"version":"1.0.0"}}`,
		"no targets":         `{"version":3,"project":{"frameworks":{"net8.0":{}}}}`,
		// A classic project restores every declared alias against its own
		// framework, so the key repeats and one alias's packages are lost.
		"fewer frameworks restored than declared": `{
		  "version": 3,
		  "targets": { ".NETFramework,Version=v4.0": {} },
		  "project": {
		    "restore": { "originalTargetFrameworks": [ "netcoreapp1.1", "netcoreapp1.2" ] },
		    "frameworks": {
		      "net40": { "targetAlias": "netcoreapp1.1" },
		      "net40": { "targetAlias": "netcoreapp1.2" }
		    }
		  }
		}`,
	}

	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, projectAssetsFile, content)

			log := &recordingLogger{}

			results, err := scatest.Run(context.Background(), Plugin{}, log, dir, ecosystems.NewPluginOptions())
			require.NoError(t, err, "an unusable assets file is not a returned error")
			assert.Empty(t, results, "nothing is reported, so the legacy resolver still runs")
			assert.NotEmpty(t, log.errs, "but the user is told why we skipped it")
		})
	}
}

// A restore that wrote the section but not its contents leaves a framework that
// cannot resolve. That is reported against the framework, not deferred: the
// runtime is known, so the project has an identity to attach the failure to.
func TestPlugin_DeclaredFrameworkThatCannotResolveIsReported(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, `{
      "version": 3,
      "targets": { "net8.0": null },
      "projectFileDependencyGroups": { "net8.0": [ "Newtonsoft.Json >= 13.0.3" ] },
      "project": { "version": "1.0.0", "frameworks": { "net8.0": { "targetAlias": "net8.0" } } }
    }`)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	require.Error(t, results[0].Error)
	assert.Nil(t, results[0].DepGraph)

	require.NotNil(t, results[0].ProjectDescriptor.Identity.TargetRuntime)
	assert.Equal(t, "net8.0", *results[0].ProjectDescriptor.Identity.TargetRuntime)
}

// Every emitted result carries a target runtime, including the ones that failed.
func TestPlugin_EveryResultCarriesATargetRuntime(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, multiTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.NotEmpty(t, results)

	for _, result := range results {
		require.NotNil(t, result.ProjectDescriptor.Identity.TargetRuntime)
		assert.NotEmpty(t, *result.ProjectDescriptor.Identity.TargetRuntime)
	}
}

// A project we skipped must not be excluded from the resolver that could still
// handle it, which is what claiming the file would do.
func TestPlugin_UnusableAssetsFileClaimsNothing(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, filepath.Join("Broken", objDir, projectAssetsFile), "{ not json")
	write(t, dir, filepath.Join("Healthy", objDir, projectAssetsFile), singleTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithAllProjects(true))
	require.NoError(t, err)

	// The healthy project resolves and is claimed; the broken one is absent
	// entirely, so nothing downstream is told to skip it.
	require.Len(t, results, 1)
	assert.Equal(t, "Healthy", results[0].ProjectDescriptor.Identity.RootComponentName)
	assert.Equal(t, []string{filepath.Join("Healthy", objDir, projectAssetsFile)}, results[0].ProcessedFiles)
}

// A multi-target project mixing the pre-net5 families resolves each framework
// against its own packages. Every one of those long monikers is derived from the
// short one, so none of them needs the positional fallback.
func TestPlugin_MixedLegacyFrameworksEachResolveTheirOwn(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, `{
      "version": 3,
      "targets": {
        ".NETCoreApp,Version=v3.1": { "Newtonsoft.Json/13.0.3": { "type": "package" } },
        ".NETFramework,Version=v4.7.2": { "Humanizer/2.14.1": { "type": "package" } }
      },
      "projectFileDependencyGroups": {
        ".NETCoreApp,Version=v3.1": [ "Newtonsoft.Json >= 13.0.3" ],
        ".NETFramework,Version=v4.7.2": [ "Humanizer >= 2.14.1" ]
      },
      "project": {
        "version": "1.0.0",
        "frameworks": { "netcoreapp3.1": {}, "net472": {} }
      }
    }`)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 2)

	assert.Equal(t, []string{"netcoreapp3.1", "net472"}, runtimes(t, results),
		"reported as the project declares them, not as the targets section spells them")
	assert.Contains(t, pkgIDs(results[0].DepGraph.Pkgs), "Newtonsoft.Json@13.0.3")
	assert.Contains(t, pkgIDs(results[1].DepGraph.Pkgs), "Humanizer@2.14.1")
}

// A framework whose moniker no rule derives and no prefix matches is reported as
// a failure, not dropped: the runtime is part of a project's identity, so a
// declared framework has to be accounted for either way. Its siblings still
// resolve — guessing one of theirs would report the wrong dependencies here.
func TestPlugin_UnmatchableFrameworkIsReportedNotGuessed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, `{
      "version": 3,
      "targets": {
        "net8.0": { "Newtonsoft.Json/13.0.3": { "type": "package" } },
        "some-vendor-moniker": { "Humanizer/2.14.1": { "type": "package" } }
      },
      "projectFileDependencyGroups": {
        "net8.0": [ "Newtonsoft.Json >= 13.0.3" ],
        "some-vendor-moniker": [ "Humanizer >= 2.14.1" ]
      },
      "project": {
        "version": "1.0.0",
        "frameworks": { "net8.0": { "targetAlias": "net8.0" }, "another-vendor-moniker": {} }
      }
    }`)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 2, "both declared frameworks are accounted for")

	byRuntime := map[string]ecosystems.SCAResult{}
	for _, result := range results {
		require.NotNil(t, result.ProjectDescriptor.Identity.TargetRuntime)
		byRuntime[*result.ProjectDescriptor.Identity.TargetRuntime] = result
	}

	resolved := byRuntime["net8.0"]
	require.NoError(t, resolved.Error)
	assert.Contains(t, pkgIDs(resolved.DepGraph.Pkgs), "Newtonsoft.Json@13.0.3")

	// Reported as a failure rather than dropped, and still carrying the runtime
	// that identifies it.
	failed := byRuntime["another-vendor-moniker"]
	require.Error(t, failed.Error)
	assert.Nil(t, failed.DepGraph)
	assert.Contains(t, detailOf(t, failed.Error), "another-vendor-moniker")
}

func TestPlugin_NoTargetFiles(t *testing.T) {
	dir := writeFiles(t, "README.md", "src/main.go")
	log := &recordingLogger{}

	results, err := scatest.Run(context.Background(), Plugin{}, log, dir, ecosystems.NewPluginOptions())
	require.NoError(t, err, "a directory with no .NET projects is not an error")
	assert.Empty(t, results, "no results are emitted")
	assert.Empty(t, log.errs, "and nothing is reported as a failure")
	assert.Contains(t, strings.Join(log.debug, "\n"), "No .NET target files found")
}

func TestPlugin_NilLoggerAndNilOptions(t *testing.T) {
	dir := writeFiles(t, projectAssetsFile)

	results, err := scatest.Run(context.Background(), Plugin{}, nil, dir, nil)
	require.NoError(t, err)
	assert.Len(t, results, 1)
}

func TestPlugin_AllProjects(t *testing.T) {
	dir := writeFiles(t,
		"src/App/"+objDir+"/"+projectAssetsFile,
		"src/Lib/"+objDir+"/"+projectAssetsFile,
		"src/Legacy/"+packagesConfigFile,
		"src/Old/"+projectJSONFile,
		"src/Old/Old.csproj",
		// A .csproj is never a target file, but it names the project an SDK-style
		// result identifies on. src/Lib deliberately has none.
		"src/App/App.csproj",
		// Not target files, or not reachable.
		"MySolution.sln",
		"paket.dependencies",
		"node_modules/pkg/"+projectAssetsFile,
		".build/"+projectAssetsFile,
	)

	opts := ecosystems.NewPluginOptions().WithAllProjects(true)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)

	// obj/ is deliberately not pruned: the CLI ignores only node_modules and
	// .build (src/lib/find-files.ts:55), so restore output stays discoverable.
	//
	// One target file per project, but not one identity shape: an SDK-style
	// project identifies on its .csproj, falling back to the assets file when it
	// has none (src/Lib). packages.config and project.json identify on the
	// manifest itself, which is what they are reported under — src/Old keeps
	// project.json even though Old.csproj sits beside it.
	assert.ElementsMatch(t, []string{
		filepath.Join("src", "App", "App.csproj"),
		filepath.Join("src", "Lib", objDir, projectAssetsFile),
		filepath.Join("src", "Legacy", packagesConfigFile),
		filepath.Join("src", "Old", projectJSONFile),
	}, relPaths(t, results))
}

// paket.dependencies is a .NET target file, but detect.ts routes it to a
// separate paket plugin rather than to nuget.
func TestPlugin_PaketIsNotOurs(t *testing.T) {
	dir := writeFiles(t, "paket.dependencies")

	opts := ecosystems.NewPluginOptions().WithTargetFile("paket.dependencies")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestPlugin_AllProjects_HonoursExcludes(t *testing.T) {
	dir := writeFiles(t, "Keep/"+projectAssetsFile, "Skip/"+projectAssetsFile)

	opts := ecosystems.NewPluginOptions().WithAllProjects(true).WithExclude([]string{"Skip"})

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join("Keep", projectAssetsFile)}, relPaths(t, results))
}

func TestPlugin_AllProjects_HonoursExcludePaths(t *testing.T) {
	dir := writeFiles(t, "Keep/"+projectAssetsFile, "Skip/"+projectAssetsFile)

	opts := ecosystems.NewPluginOptions().WithAllProjects(true).WithExcludePaths([]string{"Skip"})

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join("Keep", projectAssetsFile)}, relPaths(t, results))
}

func TestPlugin_TargetFile(t *testing.T) {
	dir := writeFiles(t, "a/"+projectAssetsFile, "b/"+projectAssetsFile)

	target := filepath.Join("b", projectAssetsFile)
	opts := ecosystems.NewPluginOptions().WithTargetFile(target)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, target, results[0].ProjectDescriptor.GetTargetFile())
	assert.Equal(t, "b", results[0].ProjectDescriptor.Identity.RootComponentName)
}

// A --file pointing straight at restore output must keep working: that is how
// the CLI's current static analysis is invoked.
func TestPlugin_TargetFile_ProjectAssetsInObj(t *testing.T) {
	dir := writeFiles(t, "src/App/"+objDir+"/"+projectAssetsFile)

	target := filepath.Join("src", "App", objDir, projectAssetsFile)
	opts := ecosystems.NewPluginOptions().WithTargetFile(target)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, target, results[0].ProjectDescriptor.GetTargetFile())
	assert.Equal(t, "App", results[0].ProjectDescriptor.Identity.RootComponentName,
		"obj/ is a build artifact directory, so the project is named one level up")
}

// An assets file directly in the scanned root has no relative directory to be
// named after, so the name comes from the root directory itself.
func TestPlugin_TargetFile_InScannedRoot(t *testing.T) {
	dir := writeFiles(t, projectAssetsFile)

	opts := ecosystems.NewPluginOptions().WithTargetFile(projectAssetsFile)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, filepath.Base(dir), results[0].ProjectDescriptor.Identity.RootComponentName)
}

func TestPlugin_TargetFile_UnsupportedIsSkipped(t *testing.T) {
	dir := writeFiles(t, projectAssetsFile, "package.json")

	opts := ecosystems.NewPluginOptions().WithTargetFile("package.json")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err, "another ecosystem's target file is not this plugin's concern")
	assert.Empty(t, results)
}

func TestPlugin_TargetFile_MissingReturnsError(t *testing.T) {
	dir := writeFiles(t, projectAssetsFile)

	opts := ecosystems.NewPluginOptions().WithTargetFile("Absent/" + projectAssetsFile)

	_, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, opts)
	require.Error(t, err, "an explicitly requested target file that does not exist is a setup failure")
}

// A non-nil onGraph error aborts the run and reaches the caller unchanged.
func TestPlugin_OnGraphErrorAbortsRun(t *testing.T) {
	dir := writeFiles(t, "a/"+projectAssetsFile, "b/"+projectAssetsFile)

	sentinel := errors.New("consumer failed")
	calls := 0

	err := Plugin{}.BuildDepGraphsFromDir(
		context.Background(),
		logger.Nop(),
		dir,
		ecosystems.NewPluginOptions().WithAllProjects(true),
		func(ecosystems.SCAResult) error {
			calls++
			return sentinel
		},
	)

	require.ErrorIs(t, err, sentinel)
	assert.Equal(t, 1, calls, "the run stops at the first callback error")
}

func TestIsSupportedTargetFile(t *testing.T) {
	tests := map[string]bool{
		"project.assets.json":         true,
		"obj/project.assets.json":     true,
		"src/App/project.assets.json": true,
		// The .NET Framework manifests, resolved from the manifest plus the
		// packages folder beside it.
		"packages.config":            true,
		"src/Legacy/packages.config": true,
		"project.json":               true,
		// Project files are read by snyk-nuget-plugin, never discovered as targets.
		"MyApp.csproj":   false,
		"MyApp.vbproj":   false,
		"MyApp.fsproj":   false,
		"MySolution.sln": false,
		// Belongs to the paket plugin.
		"paket.dependencies": false,
		// Other ecosystems.
		"package.json":          false,
		"Directory.Build.props": false,
		"":                      false,
	}

	for path, want := range tests {
		t.Run(path, func(t *testing.T) {
			assert.Equal(t, want, isSupportedTargetFile(path))
		})
	}
}

// The dep-graph workflow passes "." when no input directory is configured,
// which is the most common CLI invocation. A relative path must still yield a
// real project name rather than ".".
func TestPlugin_RootDirOnly_RelativeDirYieldsRealName(t *testing.T) {
	dir := writeFiles(t, projectAssetsFile)
	t.Chdir(dir)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), ".", ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	assert.Equal(t, filepath.Base(dir), results[0].ProjectDescriptor.Identity.RootComponentName)
	assert.Equal(t, projectAssetsFile, results[0].ProjectDescriptor.GetTargetFile())
}

func TestRootComponentName(t *testing.T) {
	sep := string(filepath.Separator)

	tests := map[string]struct {
		path string
		want string
	}{
		"names the containing directory": {
			path: filepath.Join(sep, "work", "MyApp", projectAssetsFile),
			want: "MyApp",
		},
		"steps over obj": {
			path: filepath.Join(sep, "work", "MyApp", objDir, projectAssetsFile),
			want: "MyApp",
		},
		"steps over obj case-insensitively": {
			path: filepath.Join(sep, "work", "MyApp", "OBJ", projectAssetsFile),
			want: "MyApp",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, rootComponentName(discovery.FindResult{Path: tt.path}))
		})
	}
}

// Every emitted result must carry a target runtime, so the constructor cannot be
// called without one.
func TestNewProjectIdentity_SetsEveryField(t *testing.T) {
	id := newProjectIdentity("src/App/"+projectAssetsFile, "net8.0", "App")

	require.NotNil(t, id.TargetRuntime)
	assert.Equal(t, "net8.0", *id.TargetRuntime)
	require.NotNil(t, id.TargetFile)
	assert.Equal(t, "src/App/"+projectAssetsFile, *id.TargetFile)
	assert.Equal(t, "App", id.RootComponentName)
	assert.Equal(t, pkgManager, id.ProjectType)
}

// The packages folder changes what is reported, in both directions: a .nuspec
// contributes a package the manifest never lists, and an installed version
// overrides the one the manifest asked for. The default location is the
// manifest's grandparent, which is the classic solution layout.
func TestPlugin_PackagesFolderChangesTheReportedSet(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "Solution", "Project")
	packages := filepath.Join(root, "Solution", packagesFolderName)

	write(t, project, packagesConfigFile, `<packages>
  <package id="Swagger.Net" version="0.5.5" targetFramework="net45" />
  <package id="jQuery" version="1.9.1" targetFramework="net45" />
</packages>`)

	writeNupkg(t, packages, declaredPackage{"Swagger.Net", "0.5.5"},
		zipEntry{"Swagger.Net" + nuspecExt, []byte(swaggerNuspec)})
	makePackageDirs(t, packages, "jQuery.3.2.1")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), project, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	graph := results[0].DepGraph
	require.NotNil(t, graph)

	assert.ElementsMatch(t, []string{
		graph.GetRootPkg().ID,
		"Swagger.Net@0.5.5",
		// Declared as 1.9.1; 3.2.1 is what is installed, and what would
		// actually be exploited.
		"jQuery@3.2.1",
		// Named by no manifest, only by Swagger.Net's .nuspec.
		"WebActivator@1.5.1",
	}, pkgIDs(graph.Pkgs))

	assert.Equal(t, []string{"WebActivator@1.5.1"}, depsOf(t, graph, "Swagger.Net@0.5.5"))
}

// bootstrap's .nuspec names jquery in lower case while the project installs
// jQuery. NuGet ids are case-insensitive, so that is one package; reporting a
// second jquery@1.9.0 node is what left jQuery without a dependency path.
func TestPlugin_NuspecDependencyMatchesInstalledPackageCaseInsensitively(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "Solution", "Project")
	packages := filepath.Join(root, "Solution", packagesFolderName)

	write(t, project, packagesConfigFile, `<packages>
  <package id="bootstrap" version="3.0.0" targetFramework="net45" />
  <package id="jQuery" version="1.10.2" targetFramework="net45" />
</packages>`)

	const bootstrapNuspec = `<?xml version="1.0"?>
<package xmlns="http://schemas.microsoft.com/packaging/2011/08/nuspec.xsd">
  <metadata>
    <id>bootstrap</id>
    <version>3.0.0</version>
    <dependencies>
      <dependency id="jquery" version="1.9.0" />
    </dependencies>
  </metadata>
</package>`

	writeNupkg(t, packages, declaredPackage{"bootstrap", "3.0.0"},
		zipEntry{"bootstrap" + nuspecExt, []byte(bootstrapNuspec)})
	makePackageDirs(t, packages, "jQuery.1.10.2")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), project, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)

	graph := results[0].DepGraph
	require.NotNil(t, graph)

	assert.ElementsMatch(t,
		[]string{graph.GetRootPkg().ID, "bootstrap@3.0.0", "jQuery@1.10.2"}, pkgIDs(graph.Pkgs))
	assert.Equal(t, []string{"jQuery@1.10.2"}, depsOf(t, graph, "bootstrap@3.0.0"))
}

// A packages folder beside the manifest rather than above it is invisible to
// the derived default, which is why --packages-folder exists. snyk/cli's own
// end-to-end test for this shape passes the flag for the same reason.
func TestPlugin_PackagesFolderFlag(t *testing.T) {
	project := t.TempDir()
	packages := filepath.Join(project, packagesFolderName)

	write(t, project, packagesConfigFile,
		`<packages><package id="Swagger.Net" version="0.5.5" targetFramework="net45" /></packages>`)
	writeNupkg(t, packages, declaredPackage{"Swagger.Net", "0.5.5"},
		zipEntry{"Swagger.Net" + nuspecExt, []byte(swaggerNuspec)})

	withoutFlag, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), project, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, withoutFlag, 1)
	assert.NotContains(t, pkgIDs(withoutFlag[0].DepGraph.Pkgs), "WebActivator@1.5.1")

	withFlag, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), project,
		ecosystems.NewPluginOptions().WithPackagesFolder(packages))
	require.NoError(t, err)
	require.Len(t, withFlag, 1)
	assert.Contains(t, pkgIDs(withFlag[0].DepGraph.Pkgs), "WebActivator@1.5.1")
}

// A truncated archive means we cannot know what that package pulls in, and
// reporting the project anyway would claim the manifest while quietly omitting
// them. The legacy resolver gets it instead.
func TestPlugin_UnreadableNupkgIsLeftToLegacy(t *testing.T) {
	project := t.TempDir()
	packages := filepath.Join(project, packagesFolderName)

	write(t, project, packagesConfigFile,
		`<packages><package id="Swagger.Net" version="0.5.5" targetFramework="net45" /></packages>`)
	write(t, filepath.Join(packages, "Swagger.Net.0.5.5"), "Swagger.Net.0.5.5"+nupkgExt, "not a zip")

	log := &recordingLogger{}
	results, err := scatest.Run(context.Background(), Plugin{}, log, project,
		ecosystems.NewPluginOptions().WithPackagesFolder(packages))

	require.NoError(t, err)
	assert.Empty(t, results)
	assert.NotEmpty(t, log.errs)
}

// A scanned root that is not there at all is a setup failure, the same as a
// --file naming a path that does not exist. Reporting no target files instead
// would send the scan on to the next plugin to rediscover the same problem.
func TestPlugin_MissingScanRootIsAnError(t *testing.T) {
	_, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(),
		filepath.Join(t.TempDir(), "absent"), ecosystems.NewPluginOptions())

	require.Error(t, err)
}

// An unrestored project has no obj/, which is ordinary rather than a failure.
func TestPlugin_MissingObjDirIsNotAnError(t *testing.T) {
	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), t.TempDir(), ecosystems.NewPluginOptions())

	require.NoError(t, err)
	assert.Empty(t, results)
}

// obj/ is where restore output lives, but a project is not required to have
// one — and something else occupying the name must not take the scan down with
// it. A returned error would reach the orchestrator as a failed result.
func TestPlugin_UnreadableObjDirIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, packagesConfigFile, packagesConfigManifest)
	write(t, dir, objDir, "a regular file, not a directory")

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())

	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, packagesConfigFile, results[0].ProjectDescriptor.GetTargetFile())
}

// Discovery matches project.json by name, and an Nx workspace has one per
// package. Reporting each as an error would bury the .NET projects that really
// did fail.
func TestPlugin_OtherEcosystemsAreNotLoggedAsErrors(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "apps/web/"+projectJSONFile, `{"name": "web", "projectType": "application", "targets": {}}`)
	write(t, dir, "apps/api/"+projectJSONFile, `{"name": "api", "projectType": "library", "targets": {}}`)

	log := &recordingLogger{}
	results, err := scatest.Run(context.Background(), Plugin{}, log, dir,
		ecosystems.NewPluginOptions().WithAllProjects(true))

	require.NoError(t, err)
	assert.Empty(t, results, "they still reach the legacy resolver")
	assert.Empty(t, log.errs)
	assert.NotEmpty(t, log.debug, "and the reason is still recorded")
}

func TestPlugin_TargetFrameworkSelectsOneOfMany(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, multiTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithDotnetTargetFramework("net8.0"))
	require.NoError(t, err)
	require.Len(t, results, 1, "only the requested framework is reported")

	result := results[0]
	require.NoError(t, result.Error)
	require.NotNil(t, result.ProjectDescriptor.Identity.TargetRuntime)
	assert.Equal(t, "net8.0", *result.ProjectDescriptor.Identity.TargetRuntime)
	assert.Contains(t, pkgIDs(result.DepGraph.Pkgs), "Newtonsoft.Json@13.0.3",
		"the packages come from the requested framework, not its sibling")
	assert.Equal(t, []string{projectAssetsFile}, result.ProcessedFiles,
		"the file is still claimed, so the exclude set does not depend on the flag")
}

func TestPlugin_TargetFrameworkIsMatchedIgnoringCase(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, multiTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithDotnetTargetFramework("NET8.0"))
	require.NoError(t, err)
	require.Len(t, results, 1)

	require.NotNil(t, results[0].ProjectDescriptor.Identity.TargetRuntime)
	assert.Equal(t, "net8.0", *results[0].ProjectDescriptor.Identity.TargetRuntime,
		"the runtime is the framework the project declared, not the spelling on the command line")
}

// A moniker read from a CI variable routinely arrives with a trailing newline.
// Without trimming it matches nothing, and the scan fails with a message whose
// requested and declared monikers look identical.
func TestPlugin_TargetFrameworkIgnoresSurroundingWhitespace(t *testing.T) {
	for _, requested := range []string{" net8.0", "net8.0 ", "\tnet8.0\n"} {
		t.Run(strconv.Quote(requested), func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, projectAssetsFile, multiTargetAssets)

			results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
				ecosystems.NewPluginOptions().WithDotnetTargetFramework(requested))
			require.NoError(t, err)
			require.Len(t, results, 1)

			require.NoError(t, results[0].Error)
			require.NotNil(t, results[0].ProjectDescriptor.Identity.TargetRuntime)
			assert.Equal(t, "net8.0", *results[0].ProjectDescriptor.Identity.TargetRuntime)
		})
	}
}

// Whitespace alone is no request at all, so it must not filter everything out
// and fail the scan.
func TestPlugin_TargetFrameworkOfWhitespaceIsNoRequest(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, multiTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithDotnetTargetFramework("   "))
	require.NoError(t, err)

	assert.Empty(t, errorResults(results))
	assert.Equal(t, []string{"net6.0", "net8.0"}, runtimes(t, results),
		"every declared framework is reported, as if the flag were absent")
}

// TestPlugin_TargetFrameworkNotDeclaredIsReported encodes the design decision
// behind the filter: the framework is selected from what the manifest declares
// and never substituted into matchTargetsKey, whose single-key fallback would
// otherwise report this project's net6.0 packages under net9.0.
//
// The project itself is claimed and reports nothing — targeting something else
// is not a failure of that project — and because the filter then matched
// nothing at all, one scan-level error says so.
func TestPlugin_TargetFrameworkNotDeclaredIsReported(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, multiTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithDotnetTargetFramework("net9.0"))
	require.NoError(t, err)

	for _, result := range results {
		assert.Nil(t, result.DepGraph, "no graph is reported for a framework the project does not have")
		assert.Equal(t, []string{projectAssetsFile}, result.ProcessedFiles,
			"the file is claimed either way, so the exclude set does not depend on the flag")
	}

	problems := errorResults(results)
	require.Len(t, problems, 1, "one scan-level error, not one per project")

	detail := detailOf(t, problems[0].Error)
	assert.Contains(t, detail, "net9.0")
	assert.Contains(t, detail, "net6.0", "the frameworks the scan found are named, so the flag can be corrected")
	assert.Contains(t, detail, "net8.0")
}

// FindFiles dedupes into a map, so an --all-projects scan emits projects in
// whatever order that map yields unless discoverTargetFiles sorts them. A
// filter that matches nothing attributes its one error to the first project
// of that order. One range of the map can come out sorted by chance, which
// is why each scan is repeated.
func TestPlugin_AllProjectsOrderFollowsRelativePath(t *testing.T) {
	dir := t.TempDir()
	// Written out of lexical order. Creation order is not what a scan sees.
	for _, name := range []string{
		filepath.Join("z", packagesConfigFile),
		filepath.Join("a", packagesConfigFile),
		filepath.Join("m", packagesConfigFile),
	} {
		write(t, dir, name, packagesConfigManifest)
	}

	want := []string{
		filepath.Join("a", packagesConfigFile),
		filepath.Join("m", packagesConfigFile),
		filepath.Join("z", packagesConfigFile),
	}

	for range 20 {
		results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
			ecosystems.NewPluginOptions().WithAllProjects(true))
		require.NoError(t, err)
		require.Equal(t, want, relPaths(t, results))
	}

	for range 20 {
		results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
			ecosystems.NewPluginOptions().WithAllProjects(true).WithDotnetTargetFramework("net9.0"))
		require.NoError(t, err)

		problems := errorResults(results)
		require.Len(t, problems, 1)
		require.Equal(t, want[0], problems[0].ProjectDescriptor.GetTargetFile(),
			"a filter that matches nothing is attributed to the first project in path order")

		claims := make([]string, 0, len(want))
		for _, result := range results {
			if result.Error != nil {
				continue
			}
			require.NotNil(t, result.ResolverMetadata)
			claims = append(claims, result.ResolverMetadata.NormalisedTargetFile)
		}
		require.Equal(t, want, claims)
	}
}

// The filter reaches packages.config and project.json too. They resolve one
// dependency set rather than one per framework, but they still have exactly one
// framework, so a project targeting something else must not be reported.
func TestPlugin_TargetFrameworkReachesPackagesConfig(t *testing.T) {
	dir := writeFiles(t, packagesConfigFile) // net45

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithDotnetTargetFramework("net8.0"))
	require.NoError(t, err)

	for _, result := range results {
		assert.Nil(t, result.DepGraph, "a net45 project is not reported when net8.0 was asked for")
	}
	require.Len(t, errorResults(results), 1)
	assert.Contains(t, detailOf(t, errorResults(results)[0].Error), "net45",
		"the framework the project does declare is named")
}

func TestPlugin_TargetFrameworkKeepsAMatchingPackagesConfig(t *testing.T) {
	dir := writeFiles(t, packagesConfigFile) // net45

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithDotnetTargetFramework("net45"))
	require.NoError(t, err)
	require.Len(t, results, 1)

	require.NoError(t, results[0].Error)
	require.NotNil(t, results[0].DepGraph)
	require.NotNil(t, results[0].ProjectDescriptor.Identity.TargetRuntime)
	assert.Equal(t, "net45", *results[0].ProjectDescriptor.Identity.TargetRuntime)
}

// The claim a filtered-out project makes has to be the same one it would have
// made had it resolved. A claim only excludes the path it names, and an
// SDK-style project is reported under its .csproj — so claiming just the assets
// file under obj/ would let the legacy resolver report a project this scan
// deliberately left out, which is the whole point of claiming it.
func TestPlugin_TargetFrameworkClaimsTheProjectFileOfAProjectItLeavesOut(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, filepath.Join(objDir, projectAssetsFile), multiTargetAssets) // net6.0, net8.0
	write(t, dir, "App.csproj", csprojNet45)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithDotnetTargetFramework("net9.0"))
	require.NoError(t, err)

	claimed := make([]string, 0, len(results))
	for _, result := range results {
		claimed = append(claimed, result.ProcessedFiles...)
	}

	assert.Contains(t, claimed, "App.csproj",
		"the .csproj is what an SDK-style project is reported under, so it is what has to be excluded")
	assert.Contains(t, claimed, filepath.Join(objDir, projectAssetsFile))
}

// The case that makes the filter usable on a real solution: the projects that
// target something else are claimed and left out silently. Reporting each of
// them as an error would turn a 50-project solution into 40 warnings and a
// "40/50 projects failed" tally for a scan that did exactly what was asked.
func TestPlugin_TargetFrameworkLeavesOutNonMatchingProjectsQuietly(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, filepath.Join("Modern", projectAssetsFile), singleTargetAssets) // net8.0
	write(t, dir, filepath.Join("Legacy", projectAssetsFile), multiTargetAssets)  // net6.0, net8.0
	write(t, dir, filepath.Join("Old", packagesConfigFile), packagesConfigManifest)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithAllProjects(true).WithDotnetTargetFramework("net8.0"))
	require.NoError(t, err)

	assert.Empty(t, errorResults(results), "targeting another framework is not a failure")

	claimed := make([]string, 0, len(results))
	graphs := 0
	for _, result := range results {
		claimed = append(claimed, result.ProcessedFiles...)
		if result.DepGraph != nil {
			graphs++
			require.NotNil(t, result.ProjectDescriptor.Identity.TargetRuntime)
			assert.Equal(t, "net8.0", *result.ProjectDescriptor.Identity.TargetRuntime)
		}
	}

	assert.Equal(t, 2, graphs, "both net8.0 projects resolve; the net45 one does not")
	assert.Contains(t, claimed, filepath.Join("Old", packagesConfigFile),
		"the project left out is still claimed, so legacy cannot report it either")
}

// errorResults picks out the results carrying an error.
func errorResults(results []ecosystems.SCAResult) []ecosystems.SCAResult {
	var problems []ecosystems.SCAResult
	for _, result := range results {
		if result.Error != nil {
			problems = append(problems, result)
		}
	}

	return problems
}

func TestPlugin_AssetsProjectNameUsesTheRestoreName(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, singleTargetAssets)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, filepath.Base(dir), results[0].ProjectDescriptor.Identity.RootComponentName,
		"the derived name is kept while the flag is off, even though the restore recorded one")

	results, err = scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithAssetsProjectName(true))
	require.NoError(t, err)
	require.Len(t, results, 1)

	result := results[0]
	assert.Equal(t, "FromAssetsFile", result.ProjectDescriptor.Identity.RootComponentName)
	assert.Equal(t, "FromAssetsFile", result.DepGraph.GetRootPkg().Info.Name,
		"the graph root is renamed too — the identity and the graph must agree")
}

func TestPlugin_AssetsProjectNameFallsBackWhenTheRestoreNamedNothing(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, projectAssetsFile, multiTargetAssets)

	log := &recordingLogger{}
	results, err := scatest.Run(context.Background(), Plugin{}, log, dir,
		ecosystems.NewPluginOptions().WithAssetsProjectName(true))
	require.NoError(t, err)
	require.NotEmpty(t, results)

	assert.Equal(t, filepath.Base(dir), results[0].ProjectDescriptor.Identity.RootComponentName)
	assert.Contains(t, strings.Join(log.debug, "\n"), "restore recorded no project name",
		"the fallback is logged, so the flag does not look like it did nothing")
}

func TestPlugin_AssetsProjectNameDoesNotChangeAProjectJSONName(t *testing.T) {
	// project.json's own name override ports project-json-parser.ts, which is
	// flag-free upstream. Coupling it to --assets-project-name would be a silent
	// regression for every project.json scan.
	const named = `{"dependencies": {"Newtonsoft.Json": "8.0.3"},
      "project": { "restore": { "projectName": "FromProjectJSON" } }}`

	for _, assetsProjectName := range []bool{false, true} {
		dir := t.TempDir()
		write(t, dir, projectJSONFile, named)
		write(t, dir, "app.csproj", csprojNet45)

		// project.json is reachable only through --all-projects or --file: the
		// CLI lists it in AUTO_DETECTABLE_FILES but not DETECTABLE_FILES.
		results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir,
			ecosystems.NewPluginOptions().WithAllProjects(true).WithAssetsProjectName(assetsProjectName))
		require.NoError(t, err)
		require.Len(t, results, 1)
		assert.Equal(t, "FromProjectJSON", results[0].ProjectDescriptor.Identity.RootComponentName,
			"--assets-project-name=%t must not change a project.json name", assetsProjectName)
	}
}

func TestPlugin_DiscoverTargetFiles_RejectsSymlinkedRootManifest(t *testing.T) {
	scatest.RequireRejectsSymlinkedManifest(t, packagesConfigFile, func(dir string) error {
		_, err := Plugin{}.discoverTargetFiles(t.Context(), logger.Nop(), dir, ecosystems.NewPluginOptions())
		return err
	})
}

func TestPlugin_DiscoverTargetFiles_RejectsSymlinkedObjDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "real-obj"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "real-obj", projectAssetsFile), nil, 0o600))
	if err := os.Symlink("real-obj", filepath.Join(dir, objDir)); err != nil {
		t.Skipf("symlinks not supported on this platform: %v", err)
	}

	_, err := Plugin{}.discoverTargetFiles(t.Context(), logger.Nop(), dir, ecosystems.NewPluginOptions())

	var snykErr snyk_errors.Error
	require.True(t, errors.As(err, &snykErr), "error should be a catalog error")
	assert.Contains(t, snykErr.Detail, "symbolic link")
}

func TestPlugin_DiscoverTargetFiles_AcceptsCurrentDirectoryReachedThroughSymlink(t *testing.T) {
	base := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(base, "real"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(base, "real", packagesConfigFile), nil, 0o600))
	if err := os.Symlink("real", filepath.Join(base, "link")); err != nil {
		t.Skipf("symlinks not supported on this platform: %v", err)
	}
	t.Chdir(filepath.Join(base, "link"))

	files, err := Plugin{}.discoverTargetFiles(t.Context(), logger.Nop(), ".", ecosystems.NewPluginOptions())

	require.NoError(t, err)
	require.Len(t, files, 1)
	assert.Equal(t, packagesConfigFile, files[0].RelPath)
	assert.True(t, filepath.IsAbs(files[0].Path))
}

package depgraph

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	dg "github.com/snyk/dep-graph/go/pkg/depgraph"
	"github.com/snyk/go-application-framework/pkg/configuration"
	gafworkflow "github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/workflow"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/orchestrator"
)

// metaString reads one metadata value off a workflow.Data.
func metaString(t *testing.T, data gafworkflow.Data, key string) string {
	t.Helper()

	value, err := data.GetMetaData(key)
	require.NoError(t, err, "metadata %q should be set", key)

	return value
}

// pluginNames lists the assembled plugins in the order they will run.
func pluginNames(plugins []ecosystems.SCAPlugin) []string {
	names := make([]string, len(plugins))
	for i, p := range plugins {
		names[i] = p.GetName()
	}

	return names
}

func Test_buildSCAPlugins_dotnetResolverIsOptIn(t *testing.T) {
	tc := setupTestContext(t, false)

	plugins, buildErr := buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)

	assert.Equal(t, []string{"native", "legacycli"}, pluginNames(plugins),
		"the .NET resolver must not run unless its feature flag is set")
}

func Test_buildSCAPlugins_dotnetResolverEnabled(t *testing.T) {
	tc := setupTestContext(t, false)
	tc.config.Set(orchestrator.FlagDotnetResolver.Key, true)

	plugins, buildErr := buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)

	// legacy stays last: it is the fallback, and each plugin's processed files
	// are excluded from the plugins that follow it.
	require.Equal(t, []string{"native", "legacycli"}, pluginNames(plugins))
}

// sdkStyleProject writes a restored SDK-style project — the shape the .NET
// resolver claims.
func sdkStyleProject(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "obj", "project.assets.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(`{
      "version": 3,
      "targets": { "net8.0": { "Newtonsoft.Json/13.0.3": { "type": "package" } } },
      "projectFileDependencyGroups": { "net8.0": [ "Newtonsoft.Json >= 13.0.3" ] },
      "project": { "version": "1.0.0", "frameworks": { "net8.0": { "targetAlias": "net8.0" } } }
    }`), 0o600))

	return dir
}

// frameworkProject writes a .NET Framework project the resolver can handle: the
// targetFramework attributes NuGet writes name a runtime, so it needs no .csproj.
func frameworkProject(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	writePackagesConfig(t, dir, `<packages>
      <package id="Newtonsoft.Json" version="10.0.3" targetFramework="net45" />
    </packages>`)

	return dir
}

// unresolvableFrameworkProject writes a packages.config with nothing to name a
// runtime by — no targetFramework attributes and no .csproj beside it.
func unresolvableFrameworkProject(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	writePackagesConfig(t, dir, `<packages>
      <package id="Newtonsoft.Json" version="10.0.3" />
    </packages>`)

	return dir
}

func writePackagesConfig(t *testing.T, dir, content string) {
	t.Helper()

	require.NoError(t, os.WriteFile(filepath.Join(dir, "packages.config"), []byte(content), 0o600))
}

// Test_handleSBOMResolution_dotnetResolver drives the SBOM resolution flow over
// real .NET project directories, pinning down what the feature flag changes for
// each kind of project.
func Test_handleSBOMResolution_dotnetResolver(t *testing.T) {
	// run drives the flow with the plugin list production would assemble.
	run := func(
		t *testing.T, inputDir string, dotnetEnabled, allProjects bool, legacyTargets []string,
		configure ...func(configuration.Configuration),
	) ([]gafworkflow.Data, *LegacyHarness) {
		t.Helper()

		tc := setupTestContext(t, true)
		harness := NewLegacyHarness(tc)
		harness.ReturnTargets = legacyTargets

		tc.config.Set(configuration.INPUT_DIRECTORY, inputDir)
		tc.config.Set(workflow.FlagAllProjects, allProjects)
		if dotnetEnabled {
			tc.config.Set(orchestrator.FlagDotnetResolver.Key, true)
		}
		for _, apply := range configure {
			apply(tc.config)
		}

		plugins, buildErr := buildSCAPlugins(tc.invocationContext)
		require.NoError(t, buildErr)

		workflowData, err := handleSBOMResolutionDI(tc.invocationContext, tc.config, &nopLogger, plugins)
		require.NoError(t, err)

		return workflowData, harness
	}

	// assertResolvedGraph checks data carries the graph the .NET resolver built.
	assertResolvedGraph := func(t *testing.T, data gafworkflow.Data) {
		t.Helper()

		payload, ok := data.GetPayload().([]byte)
		require.True(t, ok, "payload should be []byte")

		graph, err := dg.UnmarshalJSON(payload)
		require.NoError(t, err)
		assert.Equal(t, "nuget", graph.PkgManager.Name)
		assert.NotEmpty(t, graph.GetRootPkg().Info.Name, "the root is named after the project directory")
		assert.Equal(t, "1.0.0", graph.GetRootPkg().Info.Version, "taken from project.version")
		assert.Len(t, graph.Pkgs, 2, "the root plus its one dependency")
	}

	// The runtime is the only thing separating the graphs a multi-targeting
	// project resolves to, so it has to reach the workflow data or those graphs
	// are indistinguishable to everything downstream.
	t.Run("flag on: each graph carries its target runtime", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "obj", "project.assets.json")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(`{
          "version": 3,
          "targets": {
            "net6.0": { "Newtonsoft.Json/13.0.1": { "type": "package" } },
            "net8.0": { "Newtonsoft.Json/13.0.3": { "type": "package" } }
          },
          "projectFileDependencyGroups": {
            "net6.0": [ "Newtonsoft.Json >= 13.0.1" ],
            "net8.0": [ "Newtonsoft.Json >= 13.0.1" ]
          },
          "project": {
            "version": "1.0.0",
            "frameworks": {
              "net6.0": { "targetAlias": "net6.0" },
              "net8.0": { "targetAlias": "net8.0" }
            }
          }
        }`), 0o600))

		workflowData, _ := run(t, dir, true, true, nil)
		require.Len(t, workflowData, 2)

		runtimes := make([]string, 0, len(workflowData))
		for _, data := range workflowData {
			// Both graphs share a target file, so this is the disambiguator.
			assert.Equal(t, filepath.Join("obj", "project.assets.json"),
				metaString(t, data, workflow.MetaKeyNormalisedTargetFile))

			runtimes = append(runtimes, metaString(t, data, workflow.MetaKeyTargetRuntime))
		}

		assert.Equal(t, []string{"net6.0", "net8.0"}, runtimes)
	})

	t.Run("flag off leaves the legacy result untouched", func(t *testing.T) {
		workflowData, harness := run(t, sdkStyleProject(t), false, false, []string{"obj/project.assets.json"})

		assert.True(t, harness.Called(), "the legacy resolver still handles .NET projects")
		assert.Len(t, workflowData, 1, "no extra dep graph is produced")
	})

	t.Run("flag on: the resolver handles an SDK-style project", func(t *testing.T) {
		workflowData, harness := run(t, sdkStyleProject(t), true, false, []string{"obj/project.assets.json"})

		assert.False(t, harness.Called(),
			"the loop stops once a plugin returns results, so legacy never runs")
		require.Len(t, workflowData, 1)
		assertResolvedGraph(t, workflowData[0])
	})

	// Claiming the file is what keeps --all-projects from reporting the project
	// twice: the claim reaches the legacy resolver as --exclude-paths. The legacy
	// harness is given a result of its own so that "one graph" is a real
	// observation rather than the mock simply having nothing to say.
	t.Run("flag on with --all-projects: the project is claimed, not duplicated", func(t *testing.T) {
		workflowData, harness := run(t, sdkStyleProject(t), true, true, []string{"package.json"})

		require.True(t, harness.Called(), "the legacy resolver still runs, for the other ecosystems")
		require.Len(t, workflowData, 2, "our .NET graph plus the legacy result for another ecosystem")
		assertResolvedGraph(t, workflowData[0])

		assert.Equal(t, filepath.Join("obj", "project.assets.json"), harness.CapturedExcludePaths(),
			"exactly the resolved project is excluded from the legacy scan, by relative path")
	})

	// A mixed repo is the shape that would break first if the claim were ever
	// widened from a file to its directory, or if ExcludePaths went from append
	// to overwrite: the manifest we declined would silently vanish.
	t.Run("flag on with --all-projects: a mixed repo keeps both projects", func(t *testing.T) {
		dir := sdkStyleProject(t)
		writePackagesConfig(t, dir, `<packages>
          <package id="Newtonsoft.Json" version="10.0.3" />
        </packages>`)

		workflowData, harness := run(t, dir, true, true, []string{"packages.config"})

		require.True(t, harness.Called())
		require.Len(t, workflowData, 2, "ours for the SDK-style project, legacy's for packages.config")
		assertResolvedGraph(t, workflowData[0])

		assert.NotContains(t, harness.CapturedExcludePaths(), "packages.config",
			"the project we did not resolve must not be excluded from the legacy scan")
	})

	// Both manifests are ours now, and each is claimed separately, so the legacy
	// resolver is told to skip both rather than reporting either a second time.
	t.Run("flag on with --all-projects: two manifests in one directory are both claimed", func(t *testing.T) {
		dir := sdkStyleProject(t)
		writePackagesConfig(t, dir, `<packages>
          <package id="Newtonsoft.Json" version="10.0.3" targetFramework="net45" />
        </packages>`)

		workflowData, harness := run(t, dir, true, true, []string{"package.json"})

		require.True(t, harness.Called())
		require.Len(t, workflowData, 3, "both .NET projects plus the legacy result for another ecosystem")

		excluded := harness.CapturedExcludePaths()
		assert.Contains(t, excluded, filepath.Join("obj", "project.assets.json"))
		assert.Contains(t, excluded, "packages.config")
	})

	// An assets file we cannot use must not be claimed, or the resolver that
	// could still handle it is told to skip it.
	t.Run("flag on: an unusable assets file falls back to legacy", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "obj", "project.assets.json")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte("{ not json"), 0o600))

		workflowData, harness := run(t, dir, true, false, []string{"obj/project.assets.json"})

		assert.True(t, harness.Called(), "the legacy resolver must still get a chance at it")
		require.Len(t, workflowData, 1, "and its result is the only one")
		assert.Empty(t, harness.CapturedExcludePaths(), "nothing was claimed from under it")
	})

	t.Run("flag on: the resolver handles a packages.config project", func(t *testing.T) {
		workflowData, harness := run(t, frameworkProject(t), true, false, []string{"packages.config"})

		assert.False(t, harness.Called(),
			"the loop stops once a plugin returns results, so legacy never runs")
		require.Len(t, workflowData, 1)

		payload, ok := workflowData[0].GetPayload().([]byte)
		require.True(t, ok)

		graph, err := dg.UnmarshalJSON(payload)
		require.NoError(t, err)
		assert.Equal(t, "nuget", graph.PkgManager.Name)
		assert.Len(t, graph.Pkgs, 2, "the root plus its one dependency")
		assert.Equal(t, "net45", metaString(t, workflowData[0], workflow.MetaKeyTargetRuntime))
	})

	// Nothing names a runtime for this project, and a .NET project has to have
	// one. It reaches the legacy resolver only because the plugin returns no
	// results at all rather than an empty graph — for a single project, that is
	// the only thing that moves the workflow on to the next plugin.
	t.Run("flag on: a packages.config with no target framework falls back to legacy", func(t *testing.T) {
		workflowData, harness := run(t, unresolvableFrameworkProject(t), true, false, []string{"packages.config"})

		assert.True(t, harness.Called(), "the legacy resolver must still handle it")
		require.Len(t, workflowData, 1, "and its result is the only one")
		assert.Empty(t, harness.CapturedExcludePaths(), "nothing was claimed from under it")
	})

	// The flag has to survive buildPluginOptions and reach the plugin; a unit
	// test on the options alone would not catch it being dropped in between.
	t.Run("flag on: --dotnet-target-framework narrows a multi-targeting project", func(t *testing.T) {
		workflowData, _ := run(t, multiTargetProject(t), true, true, nil,
			func(config configuration.Configuration) {
				config.Set(workflow.FlagDotnetTargetFramework, "net8.0")
			})

		require.Len(t, workflowData, 1, "only the requested framework is reported")
		assert.Equal(t, "net8.0", metaString(t, workflowData[0], workflow.MetaKeyTargetRuntime))
	})

	// A solution routinely mixes frameworks. The project that has the requested
	// one resolves; the project that does not is left out, and both stay claimed
	// so the legacy resolver cannot answer for either.
	t.Run("flag on: --dotnet-target-framework across projects that differ", func(t *testing.T) {
		dir := t.TempDir()
		writeAssetsProject(t, filepath.Join(dir, "Modern"), "net8.0")
		writeAssetsProject(t, filepath.Join(dir, "Legacy"), "net6.0")

		workflowData, harness := run(t, dir, true, true, nil,
			func(config configuration.Configuration) {
				config.Set(workflow.FlagDotnetTargetFramework, "net8.0")
			})

		require.Len(t, workflowData, 1, "only the project that declares net8.0 yields a graph")
		assert.Equal(t, "net8.0", metaString(t, workflowData[0], workflow.MetaKeyTargetRuntime))

		excluded := harness.CapturedExcludePaths()
		assert.Contains(t, excluded, filepath.Join("Modern", "obj", "project.assets.json"))
		assert.Contains(t, excluded, filepath.Join("Legacy", "obj", "project.assets.json"),
			"the project that lacks the framework is claimed too, so the exclude set does not depend on the flag")
	})

	// The mixed-solution case: the filter must reach packages.config too, or a
	// project targeting a framework the user filtered out is still reported.
	t.Run("flag on: --dotnet-target-framework reaches a packages.config project", func(t *testing.T) {
		dir := t.TempDir()
		writeAssetsProject(t, filepath.Join(dir, "Modern"), "net8.0")
		writePackagesConfig(t, dir, `<packages>
          <package id="Newtonsoft.Json" version="10.0.3" targetFramework="net45" />
        </packages>`)

		workflowData, harness := run(t, dir, true, true, nil,
			func(config configuration.Configuration) {
				config.Set(workflow.FlagDotnetTargetFramework, "net8.0")
			})

		require.Len(t, workflowData, 1, "the net45 project is not reported")
		assert.Equal(t, "net8.0", metaString(t, workflowData[0], workflow.MetaKeyTargetRuntime))

		excluded := harness.CapturedExcludePaths()
		assert.Contains(t, excluded, "packages.config",
			"the project left out is still claimed, so legacy cannot report it either")
	})

	// Being out of scope is not a failure: a project targeting another framework
	// must not surface as a warning or count toward the failed-projects tally.
	t.Run("flag on: a project left out by the filter is not a warning", func(t *testing.T) {
		dir := t.TempDir()
		writeAssetsProject(t, filepath.Join(dir, "Modern"), "net8.0")
		writeAssetsProject(t, filepath.Join(dir, "Legacy"), "net6.0")

		tc := setupTestContext(t, true)
		harness := NewLegacyHarness(tc)
		tc.config.Set(configuration.INPUT_DIRECTORY, dir)
		tc.config.Set(workflow.FlagAllProjects, true)
		tc.config.Set(workflow.FlagFailFast, true)
		tc.config.Set(orchestrator.FlagDotnetResolver.Key, true)
		tc.config.Set(workflow.FlagDotnetTargetFramework, "net8.0")

		plugins, buildErr := buildSCAPlugins(tc.invocationContext)
		require.NoError(t, buildErr)

		// --fail-fast aborts on any error result, so this passing at all is the
		// assertion that the filter produces none.
		workflowData, err := handleSBOMResolutionDI(tc.invocationContext, tc.config, &nopLogger, plugins)
		require.NoError(t, err, "--fail-fast must not trip on a project that targets another framework")
		require.Len(t, workflowData, 1)
		assert.Equal(t, "net8.0", metaString(t, workflowData[0], workflow.MetaKeyTargetRuntime))
		assert.Contains(t, harness.CapturedExcludePaths(), filepath.Join("Legacy", "obj", "project.assets.json"))
	})

	// Matching nothing anywhere is a mistake in the flag, and a scan that
	// quietly tested no projects would hide it.
	t.Run("flag on: a --dotnet-target-framework matching nothing is an error", func(t *testing.T) {
		tc := setupTestContext(t, true)
		NewLegacyHarness(tc)
		tc.config.Set(configuration.INPUT_DIRECTORY, sdkStyleProject(t)) // net8.0 only
		tc.config.Set(workflow.FlagAllProjects, false)
		tc.config.Set(orchestrator.FlagDotnetResolver.Key, true)
		tc.config.Set(workflow.FlagDotnetTargetFramework, "net9.0")

		plugins, buildErr := buildSCAPlugins(tc.invocationContext)
		require.NoError(t, buildErr)

		_, err := handleSBOMResolutionDI(tc.invocationContext, tc.config, &nopLogger, plugins)
		require.Error(t, err, "the user asked for a framework that exists nowhere in the scan")
	})

	t.Run("flag on: --assets-project-name renames the project", func(t *testing.T) {
		dir := t.TempDir()
		writeAssets(t, dir, `{
          "version": 3,
          "targets": { "net8.0": { "Newtonsoft.Json/13.0.3": { "type": "package" } } },
          "projectFileDependencyGroups": { "net8.0": [ "Newtonsoft.Json >= 13.0.3" ] },
          "project": {
            "version": "1.0.0",
            "restore": { "projectName": "NamedByRestore" },
            "frameworks": { "net8.0": { "targetAlias": "net8.0" } }
          }
        }`)

		workflowData, _ := run(t, dir, true, false, nil,
			func(config configuration.Configuration) {
				config.Set(workflow.FlagNugetAssetsProjectName, true)
			})

		require.Len(t, workflowData, 1)

		payload, ok := workflowData[0].GetPayload().([]byte)
		require.True(t, ok)
		graph, err := dg.UnmarshalJSON(payload)
		require.NoError(t, err)
		assert.Equal(t, "NamedByRestore", graph.GetRootPkg().Info.Name)
	})

	// The prefix is concatenated onto the scan-root name. The target file is
	// what a monitored project is keyed by, so the flag must not move it.
	t.Run("flag on: --project-name-prefix renames the project and leaves the target file", func(t *testing.T) {
		dir := t.TempDir()
		writeAssets(t, dir, `{
          "version": 3,
          "targets": { "net8.0": { "Newtonsoft.Json/13.0.3": { "type": "package" } } },
          "projectFileDependencyGroups": { "net8.0": [ "Newtonsoft.Json >= 13.0.3" ] },
          "project": {
            "version": "1.0.0",
            "frameworks": { "net8.0": { "targetAlias": "net8.0" } }
          }
        }`)

		const prefix = "pexip/mcu/dotnet/"
		without, _ := run(t, dir, true, false, nil)
		with, _ := run(t, dir, true, false, nil, func(config configuration.Configuration) {
			config.Set(workflow.FlagNugetProjectNamePrefix, prefix)
		})

		require.Len(t, without, 1)
		require.Len(t, with, 1)

		plainPayload, ok := without[0].GetPayload().([]byte)
		require.True(t, ok)
		plainGraph, err := dg.UnmarshalJSON(plainPayload)
		require.NoError(t, err)

		prefixedPayload, ok := with[0].GetPayload().([]byte)
		require.True(t, ok)
		prefixedGraph, err := dg.UnmarshalJSON(prefixedPayload)
		require.NoError(t, err)

		assert.Equal(t, filepath.Base(dir), plainGraph.GetRootPkg().Info.Name)
		assert.Equal(t, prefix+plainGraph.GetRootPkg().Info.Name, prefixedGraph.GetRootPkg().Info.Name)
		assert.NotEmpty(t, metaString(t, without[0], workflow.MetaKeyNormalisedTargetFile))
		assert.Equal(t,
			metaString(t, without[0], workflow.MetaKeyNormalisedTargetFile),
			metaString(t, with[0], workflow.MetaKeyNormalisedTargetFile))
	})
}

func Test_buildPluginOptions_dotnetFlags(t *testing.T) {
	t.Run("defaults leave every .NET flag unset and keep the CLI identity", func(t *testing.T) {
		opts, err := buildPluginOptions(configuration.New())
		require.NoError(t, err)

		assert.Empty(t, opts.Dotnet.TargetFramework, "every declared framework is reported")
		assert.False(t, opts.Dotnet.AssetsProjectName, "the directory-derived name is kept")
		assert.Empty(t, opts.Dotnet.PackagesFolder, "the resolver derives the location")
		assert.Empty(t, opts.Dotnet.ProjectNamePrefix, "derived names are left unchanged")
		assert.True(t, opts.Dotnet.CLIProjectIdentity, "projects the CLI already monitors keep their identity")
	})

	t.Run("the .NET flags reach DotnetOptions", func(t *testing.T) {
		config := configuration.New()
		config.Set(workflow.FlagDotnetTargetFramework, "net8.0")
		config.Set(workflow.FlagNugetAssetsProjectName, true)
		// Spaces are part of the prefix. snyk-nuget-plugin concatenates the
		// string it was given and trims nothing.
		config.Set(workflow.FlagNugetProjectNamePrefix, " pexip/mcu/dotnet/ ")

		opts, err := buildPluginOptions(config)
		require.NoError(t, err)

		assert.Equal(t, "net8.0", opts.Dotnet.TargetFramework)
		assert.True(t, opts.Dotnet.AssetsProjectName)
		assert.Equal(t, " pexip/mcu/dotnet/ ", opts.Dotnet.ProjectNamePrefix)
	})

	// A moniker is not a path, so unlike --packages-folder it must survive
	// verbatim — the resolver compares it against what each project declares.
	t.Run("a target framework is forwarded verbatim", func(t *testing.T) {
		config := configuration.New()
		config.Set(workflow.FlagDotnetTargetFramework, "net7.0-windows")

		opts, err := buildPluginOptions(config)
		require.NoError(t, err)
		assert.Equal(t, "net7.0-windows", opts.Dotnet.TargetFramework)
	})

	t.Run("a packages folder is made absolute", func(t *testing.T) {
		config := configuration.New()
		config.Set(workflow.FlagNugetPkgsFolder, "packages")

		abs, err := filepath.Abs("packages")
		require.NoError(t, err)

		opts, err := buildPluginOptions(config)
		require.NoError(t, err)
		assert.Equal(t, abs, opts.Dotnet.PackagesFolder)
	})
}

// multiTargetProject writes a restored project targeting both net6.0 and net8.0.
func multiTargetProject(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	writeAssets(t, dir, `{
      "version": 3,
      "targets": {
        "net6.0": { "Newtonsoft.Json/13.0.1": { "type": "package" } },
        "net8.0": { "Newtonsoft.Json/13.0.3": { "type": "package" } }
      },
      "projectFileDependencyGroups": {
        "net6.0": [ "Newtonsoft.Json >= 13.0.1" ],
        "net8.0": [ "Newtonsoft.Json >= 13.0.1" ]
      },
      "project": {
        "version": "1.0.0",
        "frameworks": {
          "net6.0": { "targetAlias": "net6.0" },
          "net8.0": { "targetAlias": "net8.0" }
        }
      }
    }`)

	return dir
}

// writeAssetsProject writes a single-framework restored project under dir.
func writeAssetsProject(t *testing.T, dir, framework string) {
	t.Helper()

	require.NoError(t, os.MkdirAll(dir, 0o750))
	writeAssets(t, dir, fmt.Sprintf(`{
      "version": 3,
      "targets": { %[1]q: { "Newtonsoft.Json/13.0.3": { "type": "package" } } },
      "projectFileDependencyGroups": { %[1]q: [ "Newtonsoft.Json >= 13.0.3" ] },
      "project": { "version": "1.0.0", "frameworks": { %[1]q: { "targetAlias": %[1]q } } }
    }`, framework))
}

// writeAssets writes an assets file at the obj/ path a restore produces.
func writeAssets(t *testing.T, dir, content string) {
	t.Helper()

	path := filepath.Join(dir, "obj", "project.assets.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func nativePluginNames(t *testing.T, plugins []ecosystems.SCAPlugin) []string {
	t.Helper()

	native, ok := plugins[0].(interface{ PluginNames() []string })
	require.True(t, ok, "the native wrapper should expose the plugins it runs")

	return native.PluginNames()
}

func Test_buildSCAPlugins_runsUvOnceThroughTheRegistryWhenUvFlagIsOn(t *testing.T) {
	tc := setupTestContext(t, false)
	tc.config.Set(orchestrator.FlagUvResolver.Key, true)

	plugins, buildErr := buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)

	assert.Equal(t, []string{"native", "legacycli"}, pluginNames(plugins), "uv is not a plugin of its own")
	assert.Equal(t, []string{"uv"}, nativePluginNames(t, plugins))
}

func Test_buildSCAPlugins_skipsUvWithoutFlagOrSBOMResolution(t *testing.T) {
	tc := setupTestContext(t, false)
	tc.config.Set(workflow.FlagUseSBOMResolution, false)

	plugins, buildErr := buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)

	assert.Empty(t, nativePluginNames(t, plugins))
}

func Test_buildSCAPlugins_runsUvForSBOMResolutionWhenUvFlagIsOff(t *testing.T) {
	tc := setupTestContext(t, false)
	tc.config.Set(orchestrator.FlagUvResolver.Key, false)

	plugins, buildErr := buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)

	assert.Equal(t, []string{"uv"}, nativePluginNames(t, plugins))
}

func Test_buildSCAPlugins_runsPipAndPipenvOnlyWithFlagAndComponentMetadata(t *testing.T) {
	tc := setupTestContext(t, false)
	tc.config.Set(workflow.FlagUseSBOMResolution, false)

	tc.config.Set(workflow.FlagIncludeComponentMetadata, true)
	plugins, buildErr := buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)
	assert.Empty(t, nativePluginNames(t, plugins), "the feature flag is off")

	tc.config.Set(orchestrator.FlagPythonResolver.Key, true)
	tc.config.Set(workflow.FlagIncludeComponentMetadata, false)
	plugins, buildErr = buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)
	assert.Empty(t, nativePluginNames(t, plugins), "component metadata is off")

	tc.config.Set(workflow.FlagIncludeComponentMetadata, true)
	plugins, buildErr = buildSCAPlugins(tc.invocationContext)
	require.NoError(t, buildErr)
	assert.Equal(t, []string{"pip", "pipenv"}, nativePluginNames(t, plugins))
}

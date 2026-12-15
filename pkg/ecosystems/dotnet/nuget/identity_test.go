package nuget

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/discovery"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/scatest"
)

// reportedAs is what a project is identified by: the target file it is
// reported under and its root name. A change to either creates a new project
// beside the one already monitored.
type reportedAs struct {
	file, name string
}

// The CLI column is what snyk CLI 1.1305.1 (snyk-nuget-plugin 4.2.0) reports for
// the same layout with SNYK_FORCE_LEGACY_CLI=1, in both its classic and
// --dotnet-runtime-resolution modes. Its getRootName is unchanged through 4.5.8.
// The SCM column is the identity SCM imports depend on.
func TestPlugin_ProjectIdentity(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		scanDir string
		options func() *ecosystems.SCAPluginOptions
		cli     []reportedAs
		scm     []reportedAs
	}{
		{
			name:    "SDK-style project under the scanned root",
			files:   map[string]string{"services/cart/Cart.csproj": csprojNet45, "services/cart/obj/project.assets.json": multiTargetAssets},
			options: allProjects,
			cli: []reportedAs{
				{"services/cart/obj/project.assets.json", scanRootName},
				{"services/cart/obj/project.assets.json", scanRootName},
			},
			scm: []reportedAs{
				{"services/cart/Cart.csproj", "cart"},
				{"services/cart/Cart.csproj", "cart"},
			},
		},
		{
			name:    "SDK-style project that is the scanned root",
			files:   map[string]string{"Cart.csproj": csprojNet45, "obj/project.assets.json": multiTargetAssets},
			options: ecosystems.NewPluginOptions,
			cli: []reportedAs{
				{"obj/project.assets.json", scanRootName},
				{"obj/project.assets.json", scanRootName},
			},
			scm: []reportedAs{
				{"Cart.csproj", scanRootName},
				{"Cart.csproj", scanRootName},
			},
		},
		{
			name:    "SDK-style project named by --file",
			files:   map[string]string{"services/cart/Cart.csproj": csprojNet45, "services/cart/obj/project.assets.json": multiTargetAssets},
			options: targetFile("services/cart/obj/project.assets.json"),
			cli: []reportedAs{
				{"services/cart/obj/project.assets.json", scanRootName},
				{"services/cart/obj/project.assets.json", scanRootName},
			},
			scm: []reportedAs{
				{"services/cart/Cart.csproj", "cart"},
				{"services/cart/Cart.csproj", "cart"},
			},
		},
		{
			name:    "SDK-style project scanned from its own directory",
			files:   map[string]string{"services/cart/Cart.csproj": csprojNet45, "services/cart/obj/project.assets.json": multiTargetAssets},
			scanDir: "services/cart",
			options: ecosystems.NewPluginOptions,
			cli: []reportedAs{
				{"obj/project.assets.json", "cart"},
				{"obj/project.assets.json", "cart"},
			},
			scm: []reportedAs{
				{"Cart.csproj", "cart"},
				{"Cart.csproj", "cart"},
			},
		},
		{
			name:    "--assets-project-name with a name recorded by the restore",
			files:   map[string]string{"services/cart/Cart.csproj": csprojNet45, "services/cart/obj/project.assets.json": singleTargetAssets},
			options: func() *ecosystems.SCAPluginOptions { return allProjects().WithAssetsProjectName(true) },
			cli:     []reportedAs{{"services/cart/obj/project.assets.json", "FromAssetsFile"}},
			scm:     []reportedAs{{"services/cart/Cart.csproj", "FromAssetsFile"}},
		},
		{
			name:    "--assets-project-name with no name recorded",
			files:   map[string]string{"services/cart/Cart.csproj": csprojNet45, "services/cart/obj/project.assets.json": multiTargetAssets},
			options: func() *ecosystems.SCAPluginOptions { return allProjects().WithAssetsProjectName(true) },
			cli: []reportedAs{
				{"services/cart/obj/project.assets.json", scanRootName},
				{"services/cart/obj/project.assets.json", scanRootName},
			},
			scm: []reportedAs{
				{"services/cart/Cart.csproj", "cart"},
				{"services/cart/Cart.csproj", "cart"},
			},
		},
		{
			name:    "assets file with no project file beside it",
			files:   map[string]string{"services/orphan/obj/project.assets.json": singleTargetAssets},
			options: allProjects,
			cli:     []reportedAs{{"services/orphan/obj/project.assets.json", scanRootName}},
			scm:     []reportedAs{{"services/orphan/obj/project.assets.json", "orphan"}},
		},
		{
			name:    "packages.config beside a .csproj",
			files:   map[string]string{"services/web/packages.config": packagesConfigManifest, "services/web/Web.csproj": csprojNet45},
			options: allProjects,
			cli:     []reportedAs{{"services/web/packages.config", scanRootName}},
			scm:     []reportedAs{{"services/web/Web.csproj", "project"}},
		},
		{
			name:    "packages.config beside a .vbproj",
			files:   map[string]string{"services/web/packages.config": packagesConfigManifest, "services/web/Web.vbproj": ""},
			options: allProjects,
			cli:     []reportedAs{{"services/web/packages.config", scanRootName}},
			scm:     []reportedAs{{"services/web/Web.vbproj", "project"}},
		},
		{
			name:    "packages.config named by --file",
			files:   map[string]string{"services/web/packages.config": packagesConfigManifest, "services/web/Web.csproj": csprojNet45},
			options: targetFile("services/web/packages.config"),
			cli:     []reportedAs{{"services/web/packages.config", scanRootName}},
			scm:     []reportedAs{{"services/web/Web.csproj", "project"}},
		},
		{
			name:    "packages.config with no project file",
			files:   map[string]string{"services/flat/packages.config": packagesConfigManifest},
			options: allProjects,
			cli:     []reportedAs{{"services/flat/packages.config", scanRootName}},
			scm:     []reportedAs{{"services/flat/packages.config", "project"}},
		},
		{
			name:    "project.json beside a .csproj",
			files:   map[string]string{"services/app/project.json": projectJSONManifest, "services/app/App.csproj": csprojNet45},
			options: allProjects,
			cli:     []reportedAs{{"services/app/project.json", scanRootName}},
			scm:     []reportedAs{{"services/app/project.json", "project"}},
		},
		{
			name:    "project.json that names its project",
			files:   map[string]string{"services/app/project.json": namedProjectJSON, "services/app/App.csproj": csprojNet45},
			options: allProjects,
			cli:     []reportedAs{{"services/app/project.json", "FromProjectJSON"}},
			scm:     []reportedAs{{"services/app/project.json", "project"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), scanRootName)
			for name, content := range tt.files {
				write(t, root, name, content)
			}
			dir := filepath.Join(root, tt.scanDir)

			scm := scan(t, dir, tt.options())
			cli := scan(t, dir, tt.options().WithCLIProjectIdentity(true))

			assert.ElementsMatch(t, tt.scm, identities(t, scm), "SCM identity")
			assert.ElementsMatch(t, tt.cli, identities(t, cli), "CLI identity")

			require.Len(t, cli, len(scm))
			for i := range scm {
				assert.Equal(t, scm[i].ProcessedFiles, cli[i].ProcessedFiles,
					"the identity must not change what a result claims, or the legacy resolver reports the project again")
				assert.Equal(t, scm[i].ProjectDescriptor.Identity.TargetRuntime, cli[i].ProjectDescriptor.Identity.TargetRuntime)
			}
		})
	}
}

// A filter that matches nothing reports its error against a project the scan
// found, so it must name that project the way a result for it would.
func TestPlugin_ProjectIdentityOfAFilterThatMatchedNothing(t *testing.T) {
	root := filepath.Join(t.TempDir(), scanRootName)
	write(t, root, "services/cart/Cart.csproj", csprojNet45)
	write(t, root, "services/cart/obj/project.assets.json", multiTargetAssets)

	options := allProjects().WithDotnetTargetFramework("net9.0").WithCLIProjectIdentity(true)

	results := scan(t, root, options)
	require.NotEmpty(t, results)

	last := results[len(results)-1]
	require.Error(t, last.Error)
	assert.Equal(t, reportedAs{"services/cart/obj/project.assets.json", scanRootName}, identities(t, results[len(results)-1:])[0])
}

// The legacy CLI named projects after the scan root as typed, not as resolved:
// snyk-nuget-plugin takes path.basename of the path the CLI passed it.
func TestPlugin_CLIIdentityTakesTheScanRootAsGiven(t *testing.T) {
	tests := []struct {
		name    string
		cwd     string
		dir     string
		options func() *ecosystems.SCAPluginOptions
		cli     []reportedAs
		scm     []reportedAs
	}{
		{
			name:    "the current directory as .",
			cwd:     "services/cart",
			dir:     ".",
			options: ecosystems.NewPluginOptions,
			cli:     []reportedAs{{"obj/project.assets.json", "."}},
			scm:     []reportedAs{{"Cart.csproj", "cart"}},
		},
		{
			name:    "the current directory as ./",
			cwd:     "services/cart",
			dir:     "./",
			options: ecosystems.NewPluginOptions,
			cli:     []reportedAs{{"obj/project.assets.json", "."}},
			scm:     []reportedAs{{"Cart.csproj", "cart"}},
		},
		{
			name:    "the parent directory as ..",
			cwd:     "services/cart/obj",
			dir:     "..",
			options: ecosystems.NewPluginOptions,
			cli:     []reportedAs{{"obj/project.assets.json", ".."}},
			scm:     []reportedAs{{"Cart.csproj", "cart"}},
		},
		{
			name:    "a relative path",
			dir:     "services/cart",
			options: ecosystems.NewPluginOptions,
			cli:     []reportedAs{{"obj/project.assets.json", "cart"}},
			scm:     []reportedAs{{"Cart.csproj", "cart"}},
		},
		{
			name:    "every project under .",
			dir:     ".",
			options: allProjects,
			cli:     []reportedAs{{"services/cart/obj/project.assets.json", "."}},
			scm:     []reportedAs{{"services/cart/Cart.csproj", "cart"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), scanRootName)
			write(t, root, "services/cart/Cart.csproj", csprojNet45)
			write(t, root, "services/cart/obj/project.assets.json", singleTargetAssets)
			t.Chdir(filepath.Join(root, tt.cwd))

			assert.ElementsMatch(t, tt.scm, identities(t, scan(t, tt.dir, tt.options())), "SCM identity")
			assert.ElementsMatch(t, tt.cli, identities(t, scan(t, tt.dir, tt.options().WithCLIProjectIdentity(true))), "CLI identity")
		})
	}
}

// The legacy CLI reported --file exactly as typed.
func TestPlugin_CLIIdentityReportsTheTargetFileAsGiven(t *testing.T) {
	root := filepath.Join(t.TempDir(), scanRootName)
	write(t, root, "services/cart/Cart.csproj", csprojNet45)
	write(t, root, "services/cart/obj/project.assets.json", singleTargetAssets)
	write(t, root, "services/web/Web.csproj", csprojNet45)
	write(t, root, "services/web/packages.config", packagesConfigManifest)
	write(t, root, "services/app/App.csproj", csprojNet45)
	write(t, root, "services/app/project.json", projectJSONManifest)

	absolute := filepath.Join(root, "services/cart/obj/project.assets.json")

	tests := []struct {
		file string
		scm  reportedAs
	}{
		{"./services/cart/obj/project.assets.json", reportedAs{"services/cart/Cart.csproj", "cart"}},
		{"services//cart/obj/project.assets.json", reportedAs{"services/cart/Cart.csproj", "cart"}},
		{absolute, reportedAs{"services/cart/Cart.csproj", "cart"}},
		{"./services/web/packages.config", reportedAs{"services/web/Web.csproj", "project"}},
		{"./services/app/project.json", reportedAs{"services/app/project.json", "project"}},
	}

	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			options := func() *ecosystems.SCAPluginOptions { return ecosystems.NewPluginOptions().WithTargetFile(tt.file) }

			assert.Equal(t, []reportedAs{tt.scm}, identities(t, scan(t, root, options())), "SCM identity")
			assert.Equal(t, []reportedAs{{tt.file, scanRootName}},
				identities(t, scan(t, root, options().WithCLIProjectIdentity(true))), "CLI identity")
		})
	}
}

// customerPrefix is the prefix from OSF-666. snyk-nuget-plugin prepends it
// with no separator of its own, so the slash is part of the flag value.
const customerPrefix = "pexip/mcu/dotnet/"

// upstreamPrefix is the value inspect.spec.ts (snyk-nuget-plugin v4.7.0)
// passes as project-name-prefix. The expected name is that string plus the
// scan-root base name.
const upstreamPrefix = "custom-prefix/"

// TestPlugin_ProjectNamePrefixMatchesNugetPluginGetRootName pins the customer
// failure: an assets scan of a directory named libs is reported as
// <prefix>libs, on both the descriptor and the graph, and nowhere else.
func TestPlugin_ProjectNamePrefixMatchesNugetPluginGetRootName(t *testing.T) {
	root := filepath.Join(t.TempDir(), "libs")
	write(t, root, "libs.csproj", csprojNet45)
	write(t, root, filepath.Join("obj", "project.assets.json"), singleTargetAssets)

	plain := ecosystems.NewPluginOptions().WithCLIProjectIdentity(true)
	prefixed := ecosystems.NewPluginOptions().WithCLIProjectIdentity(true).WithProjectNamePrefix(customerPrefix)

	without := scan(t, root, plain)
	with := scan(t, root, prefixed)

	require.Len(t, without, 1)
	require.Len(t, with, 1)
	assert.Equal(t, "libs", without[0].ProjectDescriptor.Identity.RootComponentName)
	assert.Equal(t, customerPrefix+"libs", with[0].ProjectDescriptor.Identity.RootComponentName)
	assert.Equal(t, customerPrefix+"libs", with[0].DepGraph.GetRootPkg().Info.Name)
	assert.Equal(t, without[0].ProjectDescriptor.GetTargetFile(), with[0].ProjectDescriptor.GetTargetFile())
	assert.Equal(t, without[0].ProcessedFiles, with[0].ProcessedFiles)
}

// A prefix with no separator stays glued to the name, and surrounding
// whitespace is kept. getRootName does not insert or trim anything.
func TestPlugin_ProjectNamePrefixIsConcatenatedVerbatim(t *testing.T) {
	root := filepath.Join(t.TempDir(), "libs")
	write(t, root, "libs.csproj", csprojNet45)
	write(t, root, filepath.Join("obj", "project.assets.json"), singleTargetAssets)

	tests := []struct {
		prefix string
		want   string
	}{
		{prefix: "pre", want: "prelibs"},
		{prefix: " pexip/mcu/dotnet/ ", want: " pexip/mcu/dotnet/ libs"},
		{prefix: "", want: "libs"},
	}

	for _, tt := range tests {
		t.Run(tt.prefix, func(t *testing.T) {
			results := scan(t, root, ecosystems.NewPluginOptions().WithCLIProjectIdentity(true).WithProjectNamePrefix(tt.prefix))
			require.Len(t, results, 1)
			assert.Equal(t, tt.want, results[0].ProjectDescriptor.Identity.RootComponentName)
			assert.Equal(t, tt.want, results[0].DepGraph.GetRootPkg().Info.Name)
		})
	}
}

// inspect.spec.ts: `custom-prefix/` plus the directory the manifest lives in,
// for an assets file with no project beside it and for packages.config.
func TestPlugin_ProjectNamePrefixMirrorsInspectSpec(t *testing.T) {
	tests := []struct {
		dir   string
		files map[string]string
	}{
		{
			dir:   "no-csproj",
			files: map[string]string{"obj/project.assets.json": singleTargetAssets},
		},
		{
			dir:   "config-only",
			files: map[string]string{"packages.config": packagesConfigManifest},
		},
	}

	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), tt.dir)
			for name, content := range tt.files {
				write(t, root, name, content)
			}

			plain := resultsByIdentity(t, scan(t, root, ecosystems.NewPluginOptions().WithCLIProjectIdentity(true)))
			prefixed := resultsByIdentity(t, scan(t, root, ecosystems.NewPluginOptions().WithCLIProjectIdentity(true).WithProjectNamePrefix(upstreamPrefix)))

			require.NotEmpty(t, prefixed)
			require.Len(t, prefixed, len(plain))
			for key, got := range prefixed {
				base, ok := plain[key]
				require.Truef(t, ok, "prefixed scan has no match for %q runtime %q", key.file, key.runtime)
				assert.Equal(t, upstreamPrefix+tt.dir, got.ProjectDescriptor.Identity.RootComponentName)
				require.NotNil(t, got.DepGraph)
				assert.Equal(t, upstreamPrefix+tt.dir, got.DepGraph.GetRootPkg().Info.Name)
				assert.Equal(t, base.ProjectDescriptor.GetTargetFile(), got.ProjectDescriptor.GetTargetFile())
				assert.Equal(t, base.ProcessedFiles, got.ProcessedFiles)
			}
		})
	}
}

// Every project found by --all-projects or named by --file takes the scan
// root's base name, then the prefix. The target file is the one the CLI
// already reported.
func TestPlugin_ProjectNamePrefixUsesTheScanRootForEveryProject(t *testing.T) {
	root := filepath.Join(t.TempDir(), "libs")
	write(t, root, "services/cart/Cart.csproj", csprojNet45)
	write(t, root, "services/cart/obj/project.assets.json", multiTargetAssets)
	write(t, root, "services/web/Web.csproj", csprojNet45)
	write(t, root, "services/web/packages.config", packagesConfigManifest)

	wantName := customerPrefix + "libs"

	t.Run("--all-projects", func(t *testing.T) {
		plain := resultsByIdentity(t, scan(t, root, allProjects().WithCLIProjectIdentity(true)))
		prefixed := resultsByIdentity(t, scan(t, root, allProjects().WithCLIProjectIdentity(true).WithProjectNamePrefix(customerPrefix)))

		require.NotEmpty(t, prefixed)
		require.Len(t, prefixed, len(plain))
		for key, got := range prefixed {
			base, ok := plain[key]
			require.Truef(t, ok, "prefixed scan has no match for %q runtime %q", key.file, key.runtime)
			assert.Equal(t, wantName, got.ProjectDescriptor.Identity.RootComponentName)
			require.NotNil(t, got.DepGraph)
			assert.Equal(t, wantName, got.DepGraph.GetRootPkg().Info.Name)
			assert.Equal(t, base.ProjectDescriptor.GetTargetFile(), got.ProjectDescriptor.GetTargetFile())
			assert.Equal(t, base.ProcessedFiles, got.ProcessedFiles)
		}
	})

	t.Run("--file", func(t *testing.T) {
		file := "services/web/packages.config"
		options := func(prefix string) *ecosystems.SCAPluginOptions {
			return ecosystems.NewPluginOptions().WithTargetFile(file).WithCLIProjectIdentity(true).WithProjectNamePrefix(prefix)
		}

		plain := scan(t, root, options(""))
		prefixed := scan(t, root, options(customerPrefix))

		require.Len(t, plain, 1)
		require.Len(t, prefixed, 1)
		assert.Equal(t, "libs", plain[0].ProjectDescriptor.Identity.RootComponentName)
		assert.Equal(t, wantName, prefixed[0].ProjectDescriptor.Identity.RootComponentName)
		assert.Equal(t, wantName, prefixed[0].DepGraph.GetRootPkg().Info.Name)
		assert.Equal(t, file, prefixed[0].ProjectDescriptor.GetTargetFile())
		assert.Equal(t, plain[0].ProcessedFiles, prefixed[0].ProcessedFiles)
	})
}

// A name the restore or project.json recorded wins, and the prefix is not
// applied to it. With nothing recorded, the derived name is prefixed.
func TestPlugin_ProjectNamePrefixSkipsRecordedNames(t *testing.T) {
	t.Run("assets project name wins unprefixed", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "libs.csproj", csprojNet45)
		write(t, root, filepath.Join("obj", "project.assets.json"), singleTargetAssets)

		results := scan(t, root, ecosystems.NewPluginOptions().
			WithCLIProjectIdentity(true).
			WithAssetsProjectName(true).
			WithProjectNamePrefix(customerPrefix))
		require.Len(t, results, 1)
		assert.Equal(t, "FromAssetsFile", results[0].ProjectDescriptor.Identity.RootComponentName)
		assert.Equal(t, "FromAssetsFile", results[0].DepGraph.GetRootPkg().Info.Name)
	})

	t.Run("a recorded assets name is ignored until the flag asks for it", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "libs.csproj", csprojNet45)
		write(t, root, filepath.Join("obj", "project.assets.json"), singleTargetAssets)

		results := scan(t, root, ecosystems.NewPluginOptions().
			WithCLIProjectIdentity(true).
			WithProjectNamePrefix(customerPrefix))
		require.Len(t, results, 1)
		assert.Equal(t, customerPrefix+"libs", results[0].ProjectDescriptor.Identity.RootComponentName)
	})

	t.Run("no recorded assets name falls back to the prefixed derived name", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "libs.csproj", csprojNet45)
		write(t, root, filepath.Join("obj", "project.assets.json"), multiTargetAssets)

		results := scan(t, root, ecosystems.NewPluginOptions().
			WithCLIProjectIdentity(true).
			WithAssetsProjectName(true).
			WithProjectNamePrefix(customerPrefix))
		require.NotEmpty(t, results)
		for _, result := range results {
			assert.Equal(t, customerPrefix+"libs", result.ProjectDescriptor.Identity.RootComponentName)
			require.NotNil(t, result.DepGraph)
			assert.Equal(t, customerPrefix+"libs", result.DepGraph.GetRootPkg().Info.Name)
		}
	})

	t.Run("project.json restore.projectName stays unprefixed", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "services/app/project.json", namedProjectJSON)
		write(t, root, "services/app/App.csproj", csprojNet45)

		for _, assetsProjectName := range []bool{false, true} {
			results := scan(t, root, allProjects().
				WithCLIProjectIdentity(true).
				WithAssetsProjectName(assetsProjectName).
				WithProjectNamePrefix(customerPrefix))
			require.Len(t, results, 1)
			assert.Equal(t, "FromProjectJSON", results[0].ProjectDescriptor.Identity.RootComponentName,
				"assets-project-name=%t", assetsProjectName)
			assert.Equal(t, "FromProjectJSON", results[0].DepGraph.GetRootPkg().Info.Name)
		}
	})

	t.Run("project.json with no recorded name is prefixed", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "services/app/project.json", projectJSONManifest)
		write(t, root, "services/app/App.csproj", csprojNet45)

		results := scan(t, root, allProjects().WithCLIProjectIdentity(true).WithProjectNamePrefix(customerPrefix))
		require.Len(t, results, 1)
		assert.Equal(t, customerPrefix+"libs", results[0].ProjectDescriptor.Identity.RootComponentName)
	})
}

// Multi-target graphs, a framework the assets file cannot resolve, and a
// project --dotnet-target-framework claims without reporting all carry the
// prefixed name where a name is reported. Claim-only results have no identity;
// their target file and claimed files stay what they were.
func TestPlugin_ProjectNamePrefixOnEveryResultKind(t *testing.T) {
	const prefix = customerPrefix

	t.Run("multi-target projects", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "libs.csproj", csprojNet45)
		write(t, root, filepath.Join("obj", "project.assets.json"), multiTargetAssets)

		plain := resultsByIdentity(t, scan(t, root, ecosystems.NewPluginOptions().WithCLIProjectIdentity(true)))
		prefixed := resultsByIdentity(t, scan(t, root, ecosystems.NewPluginOptions().WithCLIProjectIdentity(true).WithProjectNamePrefix(prefix)))

		require.Len(t, plain, 2)
		require.Len(t, prefixed, 2)
		for key, got := range prefixed {
			base, ok := plain[key]
			require.Truef(t, ok, "prefixed scan has no match for %q runtime %q", key.file, key.runtime)
			assert.Equal(t, prefix+"libs", got.ProjectDescriptor.Identity.RootComponentName)
			require.NotNil(t, got.DepGraph)
			assert.Equal(t, prefix+"libs", got.DepGraph.GetRootPkg().Info.Name)
			assert.Equal(t, base.ProjectDescriptor.GetTargetFile(), got.ProjectDescriptor.GetTargetFile())
			assert.Equal(t, base.ProcessedFiles, got.ProcessedFiles)
			assert.Equal(t, base.ProjectDescriptor.Identity.TargetRuntime, got.ProjectDescriptor.Identity.TargetRuntime)
		}
	})

	t.Run("a framework with no resolved packages", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "libs.csproj", csprojNet45)
		write(t, root, filepath.Join("obj", "project.assets.json"), assetsMissingOneFramework)

		plain := resultsByIdentity(t, scan(t, root, ecosystems.NewPluginOptions().WithCLIProjectIdentity(true)))
		prefixed := resultsByIdentity(t, scan(t, root, ecosystems.NewPluginOptions().WithCLIProjectIdentity(true).WithProjectNamePrefix(prefix)))

		require.Len(t, prefixed, len(plain))
		sawError := false
		for key, got := range prefixed {
			base, ok := plain[key]
			require.Truef(t, ok, "prefixed scan has no match for %q runtime %q", key.file, key.runtime)
			assert.Equal(t, prefix+"libs", got.ProjectDescriptor.Identity.RootComponentName)
			assert.Equal(t, base.ProjectDescriptor.GetTargetFile(), got.ProjectDescriptor.GetTargetFile())
			assert.Equal(t, base.ProcessedFiles, got.ProcessedFiles)
			if key.failed {
				sawError = true
				require.Error(t, got.Error)
				assert.Nil(t, got.DepGraph)
				continue
			}
			require.NoError(t, got.Error)
			require.NotNil(t, got.DepGraph)
			assert.Equal(t, prefix+"libs", got.DepGraph.GetRootPkg().Info.Name)
		}
		assert.True(t, sawError, "the framework with no resolved packages is an error result")
	})

	t.Run("claim-only and the scan-level error under --dotnet-target-framework", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "libs")
		write(t, root, "services/cart/Cart.csproj", csprojNet45)
		write(t, root, "services/cart/obj/project.assets.json", singleTargetAssets) // net8.0
		write(t, root, "services/old/Old.csproj", csprojNet45)
		write(t, root, "services/old/packages.config", packagesConfigManifest) // net45

		options := func(prefix, framework string) *ecosystems.SCAPluginOptions {
			return allProjects().WithCLIProjectIdentity(true).WithDotnetTargetFramework(framework).WithProjectNamePrefix(prefix)
		}

		plain := resultsByIdentity(t, scan(t, root, options("", "net8.0")))
		prefixed := resultsByIdentity(t, scan(t, root, options(prefix, "net8.0")))
		require.Len(t, prefixed, len(plain))

		var claims int
		for key, got := range prefixed {
			base, ok := plain[key]
			require.Truef(t, ok, "prefixed scan has no match for %q runtime %q", key.file, key.runtime)
			require.NoError(t, got.Error, "a project that targets something else is claimed, not failed")
			assert.Equal(t, base.ProcessedFiles, got.ProcessedFiles)
			require.NotNil(t, got.ResolverMetadata)
			require.NotNil(t, base.ResolverMetadata)
			assert.Equal(t, base.ResolverMetadata.NormalisedTargetFile, got.ResolverMetadata.NormalisedTargetFile)
			if got.DepGraph == nil {
				claims++
				assert.Empty(t, got.ProjectDescriptor.GetTargetFile(),
					"a claim-only result has no descriptor; the file lives on the metadata")
				assert.Empty(t, got.ProjectDescriptor.Identity.RootComponentName,
					"a claim-only result has no project name to prefix")
				assert.NotEmpty(t, got.ResolverMetadata.NormalisedTargetFile)
				continue
			}
			assert.Equal(t, prefix+"libs", got.ProjectDescriptor.Identity.RootComponentName)
			assert.Equal(t, prefix+"libs", got.DepGraph.GetRootPkg().Info.Name)
		}
		assert.GreaterOrEqual(t, claims, 1, "the net45 project is claimed and left out")

		plainErr := resultsByIdentity(t, scan(t, root, options("", "net9.0")))
		prefixedErr := resultsByIdentity(t, scan(t, root, options(prefix, "net9.0")))
		require.Len(t, prefixedErr, len(plainErr))

		var problems int
		for key, got := range prefixedErr {
			base, ok := plainErr[key]
			require.Truef(t, ok, "prefixed scan has no match for %q runtime %q failed=%t", key.file, key.runtime, key.failed)
			require.NotNil(t, got.ResolverMetadata)
			require.NotNil(t, base.ResolverMetadata)
			assert.Equal(t, base.ResolverMetadata.NormalisedTargetFile, got.ResolverMetadata.NormalisedTargetFile)
			assert.Equal(t, base.ProcessedFiles, got.ProcessedFiles)
			if got.Error == nil {
				continue
			}
			problems++
			assert.Equal(t, prefix+"libs", got.ProjectDescriptor.Identity.RootComponentName)
			assert.Equal(t, base.ProjectDescriptor.GetTargetFile(), got.ProjectDescriptor.GetTargetFile())
		}
		require.Equal(t, 1, problems, "a filter that matches nothing is one scan-level error")
	})
}

// The prefix applies in SCM mode too, to the directory-derived name SCM
// imports use, not to the scan-root name the CLI uses. Unset, SCM names stay
// what they are. A project whose directory is the filesystem root stays "/"
// until a prefix is set, and is then named like snyk-nuget-plugin's "root"
// fallback rather than "<prefix>/".
func TestPlugin_ProjectNamePrefixInSCMMode(t *testing.T) {
	root := filepath.Join(t.TempDir(), "libs")
	write(t, root, "services/cart/Cart.csproj", csprojNet45)
	write(t, root, "services/cart/obj/project.assets.json", singleTargetAssets)
	write(t, root, "services/web/Web.csproj", csprojNet45)
	write(t, root, "services/web/packages.config", packagesConfigManifest)

	plain := resultsByIdentity(t, scan(t, root, allProjects()))
	prefixed := resultsByIdentity(t, scan(t, root, allProjects().WithProjectNamePrefix(customerPrefix)))
	cli := scan(t, root, allProjects().WithCLIProjectIdentity(true).WithProjectNamePrefix(customerPrefix))

	require.NotEmpty(t, prefixed)
	require.Len(t, prefixed, len(plain))
	require.Len(t, cli, len(prefixed))

	scmFiles := map[string]struct{}{}
	for key, got := range prefixed {
		base, ok := plain[key]
		require.Truef(t, ok, "prefixed scan has no match for %q runtime %q", key.file, key.runtime)
		assert.Equal(t, customerPrefix+base.ProjectDescriptor.Identity.RootComponentName,
			got.ProjectDescriptor.Identity.RootComponentName)
		require.NotNil(t, got.DepGraph)
		assert.Equal(t, got.ProjectDescriptor.Identity.RootComponentName, got.DepGraph.GetRootPkg().Info.Name)
		assert.Equal(t, base.ProjectDescriptor.GetTargetFile(), got.ProjectDescriptor.GetTargetFile())
		assert.Equal(t, base.ProcessedFiles, got.ProcessedFiles)
		scmFiles[got.ProjectDescriptor.GetTargetFile()] = struct{}{}
	}

	for _, result := range cli {
		assert.Equal(t, customerPrefix+"libs", result.ProjectDescriptor.Identity.RootComponentName,
			"CLI mode still names every project after the scan root, then prefixes that")
		require.NotNil(t, result.DepGraph)
		assert.Equal(t, customerPrefix+"libs", result.DepGraph.GetRootPkg().Info.Name)
		_, shared := scmFiles[result.ProjectDescriptor.GetTargetFile()]
		assert.False(t, shared, "SCM still reports the project file; CLI reports the manifest")
	}

	names := map[string]bool{}
	for _, result := range prefixed {
		names[result.ProjectDescriptor.Identity.RootComponentName] = true
	}
	assert.True(t, names[customerPrefix+"cart"])
	assert.True(t, names[customerPrefix+"web"])
	assert.False(t, names[customerPrefix+"libs"], "SCM mode does not rename every project after the scan root")
}

func TestNewProjectNaming(t *testing.T) {
	cli := ecosystems.NewPluginOptions().WithCLIProjectIdentity(true)

	t.Run("off by default", func(t *testing.T) {
		assert.Equal(t, projectNaming{}, newProjectNaming(t.TempDir(), ecosystems.NewPluginOptions()))
	})

	// snyk-nuget-plugin's getRootName falls back to the manifest's directory,
	// stepping over obj/, and then to "root".
	t.Run("the filesystem root", func(t *testing.T) {
		naming := newProjectNaming(string(filepath.Separator), cli)
		assert.Empty(t, naming.cliRootName)

		sep := string(filepath.Separator)
		assert.Equal(t, "cart", naming.rootName(discovery.FindResult{Path: filepath.Join(sep, "cart", "obj", projectAssetsFile)}, ""))
		assert.Equal(t, cliLastResortRootName, naming.rootName(discovery.FindResult{Path: filepath.Join(sep, "obj", projectAssetsFile)}, ""))
		assert.Equal(t, cliLastResortRootName, naming.rootName(discovery.FindResult{Path: filepath.Join(sep, packagesConfigFile)}, ""))
	})

	// The same fallbacks, prefixed. getRootName does (prefix || '') + (name || 'root').
	t.Run("the filesystem root with a prefix", func(t *testing.T) {
		naming := newProjectNaming(string(filepath.Separator), ecosystems.NewPluginOptions().WithCLIProjectIdentity(true).WithProjectNamePrefix("pre/"))
		sep := string(filepath.Separator)

		assert.Equal(t, "pre/cart", naming.rootName(discovery.FindResult{Path: filepath.Join(sep, "cart", "obj", projectAssetsFile)}, ""))
		assert.Equal(t, "pre/root", naming.rootName(discovery.FindResult{Path: filepath.Join(sep, "obj", projectAssetsFile)}, ""))
		assert.Equal(t, "pre/root", naming.rootName(discovery.FindResult{Path: filepath.Join(sep, packagesConfigFile)}, ""))
		assert.Equal(t, "FromAssetsFile", naming.rootName(discovery.FindResult{Path: filepath.Join(sep, "obj", projectAssetsFile)}, "FromAssetsFile"),
			"a recorded name is returned as-is")
	})

	// filepath.Base(".") is ".", and that dot is part of the name the CLI reports.
	// The slash below belongs to the prefix; a prefix without one is glued on.
	t.Run("a dot scan root is prefixed without being cleaned", func(t *testing.T) {
		file := discovery.FindResult{Path: filepath.Join("cart", "obj", projectAssetsFile)}
		with := func(prefix string) projectNaming {
			return newProjectNaming(".", ecosystems.NewPluginOptions().WithCLIProjectIdentity(true).WithProjectNamePrefix(prefix))
		}
		assert.Equal(t, "pre/.", with("pre/").rootName(file, ""))
		assert.Equal(t, "pre.", with("pre").rootName(file, ""))
	})

	// SCM imports name a project at the filesystem root "/". Renaming that
	// without a prefix would duplicate it. A prefix is a new name, so it is
	// applied to the "root" fallback snyk-nuget-plugin uses when basename("/")
	// is empty, rather than concatenated onto "/".
	t.Run("scm mode keeps slash and prefixes root", func(t *testing.T) {
		sep := string(filepath.Separator)
		file := discovery.FindResult{Path: filepath.Join(sep, packagesConfigFile)}

		scm := newProjectNaming(sep, ecosystems.NewPluginOptions())
		assert.Equal(t, sep, scm.rootName(file, ""))

		prefixed := newProjectNaming(sep, ecosystems.NewPluginOptions().WithProjectNamePrefix("pre/"))
		assert.Equal(t, "pre/root", prefixed.rootName(file, ""))
		assert.Equal(t, "FromProjectJSON", prefixed.rootName(file, "FromProjectJSON"))
	})
}

// resultIdentity matches one result from a scan to the same result from
// another scan of the same tree. Discovery order is not part of it.
//
// A claim-only result has no project descriptor, so the file is the
// normalised target file. A multi-target project shares that file across
// frameworks, and a scan-level error can share it with the claim for the
// project the error is attributed to, so the runtime and the failure are
// part of the key too.
type resultIdentity struct {
	file    string
	runtime string
	failed  bool
}

func resultIdentityOf(result ecosystems.SCAResult) resultIdentity {
	file := result.ProjectDescriptor.GetTargetFile()
	if result.ResolverMetadata != nil && result.ResolverMetadata.NormalisedTargetFile != "" {
		file = result.ResolverMetadata.NormalisedTargetFile
	}

	runtime := ""
	if result.ProjectDescriptor.Identity.TargetRuntime != nil {
		runtime = *result.ProjectDescriptor.Identity.TargetRuntime
	}

	return resultIdentity{file: file, runtime: runtime, failed: result.Error != nil}
}

func resultsByIdentity(t *testing.T, results []ecosystems.SCAResult) map[resultIdentity]ecosystems.SCAResult {
	t.Helper()

	out := make(map[resultIdentity]ecosystems.SCAResult, len(results))
	for _, result := range results {
		key := resultIdentityOf(result)
		_, duplicate := out[key]
		require.Falsef(t, duplicate, "two results share target file %q runtime %q failed=%t", key.file, key.runtime, key.failed)
		out[key] = result
	}

	return out
}

// TestPlugin_ClassicProjectSCMNaming tests that classic (non-SDK) projects
// resolved via project.assets.json use PackageId, AssemblyName, or "project"
// as the root name in SCM mode, with empty version.
func TestPlugin_ClassicProjectSCMNaming(t *testing.T) {
	tests := []struct {
		name            string
		projectContent  string
		expectedSCMName string
		expectedCLIName string
	}{
		{
			name: "classic project with PackageId",
			projectContent: `<Project>
				<PropertyGroup>
					<TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion>
					<PackageId>MyCustomPackageId</PackageId>
					<AssemblyName>SomeAssemblyName</AssemblyName>
				</PropertyGroup>
			</Project>`,
			expectedSCMName: "MyCustomPackageId",
			expectedCLIName: scanRootName,
		},
		{
			name: "classic project with AssemblyName but no PackageId",
			projectContent: `<Project>
				<PropertyGroup>
					<TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion>
					<AssemblyName>MyAssemblyName</AssemblyName>
				</PropertyGroup>
			</Project>`,
			expectedSCMName: "MyAssemblyName",
			expectedCLIName: scanRootName,
		},
		{
			name: "classic project with neither PackageId nor AssemblyName",
			projectContent: `<Project>
				<PropertyGroup>
					<TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion>
				</PropertyGroup>
			</Project>`,
			expectedSCMName: "project",
			expectedCLIName: scanRootName,
		},
		{
			name: "SDK-style project is not affected",
			projectContent: `<Project Sdk="Microsoft.NET.Sdk">
				<PropertyGroup>
					<TargetFramework>net8.0</TargetFramework>
					<PackageId>CustomId</PackageId>
				</PropertyGroup>
			</Project>`,
			expectedSCMName: "classic",
			expectedCLIName: scanRootName,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), scanRootName)
			write(t, root, "services/classic/App.csproj", tt.projectContent)
			write(t, root, "services/classic/obj/project.assets.json", singleTargetAssets)

			scm := scan(t, root, allProjects())
			cli := scan(t, root, allProjects().WithCLIProjectIdentity(true))

			require.Len(t, scm, 1)
			require.Len(t, cli, 1)

			assert.Equal(t, tt.expectedSCMName, scm[0].ProjectDescriptor.Identity.RootComponentName, "SCM name")
			assert.Equal(t, tt.expectedCLIName, cli[0].ProjectDescriptor.Identity.RootComponentName, "CLI name")

			if tt.name != "SDK-style project is not affected" {
				assert.Equal(t, "", scm[0].DepGraph.GetRootPkg().Info.Version, "SCM version should be empty for classic projects")
			}
		})
	}
}

func allProjects() *ecosystems.SCAPluginOptions {
	return ecosystems.NewPluginOptions().WithAllProjects(true)
}

func targetFile(path string) func() *ecosystems.SCAPluginOptions {
	return func() *ecosystems.SCAPluginOptions { return ecosystems.NewPluginOptions().WithTargetFile(path) }
}

func scan(t *testing.T, dir string, options *ecosystems.SCAPluginOptions) []ecosystems.SCAResult {
	t.Helper()

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), dir, options)
	require.NoError(t, err)

	return results
}

// identities returns what each result is identified by, checking that the
// graph root agrees with the descriptor: the CLI names a project after one and
// SCM imports after the other.
func identities(t *testing.T, results []ecosystems.SCAResult) []reportedAs {
	t.Helper()

	out := make([]reportedAs, len(results))
	for i, r := range results {
		name := r.ProjectDescriptor.Identity.RootComponentName
		if r.DepGraph != nil {
			assert.Equal(t, name, r.DepGraph.GetRootPkg().Info.Name, "graph root and descriptor disagree")
		}
		out[i] = reportedAs{r.ProjectDescriptor.GetTargetFile(), name}
	}

	return out
}

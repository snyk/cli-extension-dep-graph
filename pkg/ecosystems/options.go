package ecosystems

import (
	"fmt"
	"strconv"
	"strings"

	clierrors "github.com/snyk/error-catalog-golang-public/cli"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/argparser"
)

// SCAPluginOptions contains configuration options for SCA plugins,
// including global settings and language-specific options.
type SCAPluginOptions struct {
	Global GlobalOptions
	Python PythonOptions
	Gradle GradleOptions
	Bazel  BazelOptions
	Dotnet DotnetOptions
}

// GlobalOptions contains options that apply globally across all SCA plugins.
type GlobalOptions struct {
	TargetFile                    *string              `arg:"--file"`
	AllProjects                   bool                 `arg:"--all-projects"`
	IncludeDev                    bool                 `arg:"--dev,-d"`
	Exclude                       CommaSeparatedString `arg:"--exclude"`
	ExcludePaths                  CommaSeparatedString `arg:"--exclude-paths"`
	FailFast                      bool                 `arg:"--fail-fast"`
	AllowOutOfSync                bool                 // Derived from --strict-out-of-sync (inverted); parsed in NewPluginOptionsFromRawFlags.
	ForceSingleGraph              bool                 `arg:"--force-single-graph"`
	ForceIncludeWorkspacePackages bool                 `arg:"--internal-uv-workspace-packages"`
	ProjectName                   *string              `arg:"--project-name"`
	IncludeProvenance             bool                 `arg:"--include-provenance"`
	IncludeComponentMetadata      bool                 `arg:"--include-component-metadata"` // Hash and distribution URL labels; see componentmetadata.
	WorkspacePackage              *string              `arg:"--workspace-package"`
	// DetectionDepth caps how deep --all-projects discovery walks, counted in
	// path segments below the scanned root. 0 means unlimited. Parsed by
	// ParseDetectionDepth rather than by the argparser so that both entry
	// points share one validation rule.
	DetectionDepth int
	// RawFlags is the command line NewPluginOptionsFromRawFlags was given,
	// unsplit: it includes "--" and the BuildToolArgs after it, so do not parse
	// it for Snyk flags. The CLI's own sbom_resolution path does not set it.
	RawFlags []string
	// BuildToolArgs are the arguments after the first "--" on the command line.
	// A plugin that forwards them to its build tool decides where they go and
	// which ones to reject.
	BuildToolArgs []string
}

// CommaSeparatedString is a custom type that parses comma-separated values.
type CommaSeparatedString []string

// UnmarshalText implements encoding.TextUnmarshaler.
func (c *CommaSeparatedString) UnmarshalText(text []byte) error {
	*c = strings.Split(string(text), ",")
	return nil
}

// ParseDetectionDepth parses --detection-depth. Empty means absent, which
// leaves discovery unlimited — snyk/cli skips a falsy value and passes
// levelsDeep: undefined, so its own depth check never trips.
//
// Non-positive and non-numeric values are rejected, as snyk/cli rejects them.
// So are fractional ones, which is a deliberate divergence: Number() lets
// --detection-depth=3.5 past its validation and caps the walk at 3, but its
// own error message promises "a positive integer", so we surface it rather
// than silently flooring.
func ParseDetectionDepth(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}

	depth, err := strconv.Atoi(trimmed)
	if err != nil || depth <= 0 {
		return 0, clierrors.NewInvalidFlagOptionError(
			fmt.Sprintf("Unsupported value for --detection-depth flag: %q. Expected a positive integer.", raw),
		)
	}

	return depth, nil
}

// PythonOptions contains Python-specific options for dependency graph generation.
type PythonOptions struct {
	NoBuildIsolation bool `arg:"--no-build-isolation"`
	// Command is the Python interpreter pip runs under (--command). Only the pip plugin uses it.
	Command string `arg:"--command"`
}

// GradleOptions contains Gradle-specific options for dependency graph generation.
type GradleOptions struct {
	// ConfigurationMatching is a regex to select only matching Gradle configurations.
	ConfigurationMatching string `arg:"--configuration-matching"`
	// ConfigurationAttributes filters configurations by attribute values (key:value,key:value).
	ConfigurationAttributes string `arg:"--configuration-attributes"`
	// SubProject restricts scanning to a single named Gradle sub-project.
	// Accepts both --gradle-sub-project and --sub-project (legacy alias).
	SubProject string `arg:"--gradle-sub-project,--sub-project"`
	// AllSubProjects scans all sub-projects in a multi-project build.
	AllSubProjects bool `arg:"--all-sub-projects"`
	// InitScript overrides the built-in init script with a user-supplied path.
	InitScript string `arg:"--init-script"`
	// SkipWrapper bypasses gradlew discovery and forces use of the gradle command.
	SkipWrapper bool `arg:"--gradle-skip-wrapper"`
	// NormalizeDeps uses the SHAs of the dependencies provided by the IncludeProvenance flag
	// to lookup the canonical GAV coordinates of the dependency and rewrite the produced DepGraphs.
	NormalizeDeps bool `arg:"--gradle-normalize-deps"`
}

// BazelOptions contains Bazel-specific options for dependency graph generation.
type BazelOptions struct {
	TargetQuery string `arg:"--bazel-target-query"`
	MaxTargets  *int   `arg:"--bazel-max-targets"`
	Jvm         bool   `arg:"--bazel-jvm"`
	Go          bool   `arg:"--bazel-go"`
	// Platforms is forwarded verbatim as `bazel cquery --platforms=<value>`
	// when resolving a target's dependencies, so that platform-conditional
	// select()s resolve deterministically regardless of the host running the
	// scan. Named to match Bazel's own --platforms flag: --platforms is
	// documented as taking a single build target label, but also accepts a
	// comma-separated list, of which only the first entry affects analysis
	// for a single-target cquery — the same behavior applies here since we
	// forward the value unparsed. Empty means the host's auto-detected
	// platform is used. Target discovery (`bazel query`) never receives this
	// flag — it never resolves selects.
	Platforms string `arg:"--bazel-platforms"`
}

// DotnetOptions contains .NET-specific options for dependency graph generation.
type DotnetOptions struct {
	// PackagesFolder is a custom location for the packages/ folder that
	// `nuget restore` populates for packages.config and project.json projects.
	// Empty means the location is derived from the manifest's own path.
	PackagesFolder string `arg:"--packages-folder"`

	// TargetFramework narrows the scan to the one target framework named here,
	// for a solution whose owner only cares about one of the several its
	// projects target. An SDK-style project reports just that framework out of
	// the several project.assets.json declares; a packages.config or
	// project.json project, which resolves one dependency set against a single
	// framework, is either kept or left out whole.
	//
	// It only ever selects among the frameworks a project declares, and never
	// stands in for one it does not: resolving a framework against another's
	// packages is what projectAssets.matchTargetsKey exists to prevent.
	//
	// Surrounding whitespace is ignored, so a moniker read from a CI variable
	// still matches. Empty — or whitespace alone — means every framework each
	// project declares is reported, which is what the CLI documents as the
	// default.
	TargetFramework string `arg:"--dotnet-target-framework"`

	// AssetsProjectName names an SDK-style project after the project name its
	// restore recorded, rather than after the directory holding the manifest -
	// which for a project.assets.json under obj/ is all the resolver otherwise
	// has to go on. False (the default) keeps the derived name, as does a
	// restore that recorded no name. project.assets.json only: nothing in a
	// packages.config names its project, and a project.json that does is
	// already honored without a flag.
	AssetsProjectName bool `arg:"--assets-project-name"`

	// CLIProjectIdentity reports each project under the identity the legacy
	// CLI gave it: named after the scanned directory and reported under its
	// manifest, not the project file. A project the CLI already monitors then
	// keeps its history. False (the default) reports the project file, named
	// after its directory, which SCM imports depend on. Not a CLI flag: the
	// CLI entry points set it.
	CLIProjectIdentity bool

	// ProjectNamePrefix is prepended to a derived .NET project name, the way
	// snyk-nuget-plugin v4.7.0 getRootName does: the string is concatenated as
	// given, with no separator added and nothing trimmed, so a caller who
	// wants "group/name" puts the slash in the prefix. Empty (the default)
	// leaves every name unchanged. A name the manifest recorded
	// (--assets-project-name, or project.json restore.projectName) is not
	// prefixed; it already distinguishes the project.
	ProjectNamePrefix string `arg:"--project-name-prefix"`
}

func NewPluginOptions() *SCAPluginOptions {
	return &SCAPluginOptions{
		Python: PythonOptions{},
		Gradle: GradleOptions{},
		Bazel:  BazelOptions{},
		Dotnet: DotnetOptions{},
	}
}

// NewPluginOptionsFromRawFlags builds the options for a scan the CLI runs, from
// the flags it was invoked with. Only the CLI has raw flags, so the CLI's .NET
// project identity is set here too.
func NewPluginOptionsFromRawFlags(rawFlags []string) (*SCAPluginOptions, error) {
	var args struct {
		GlobalOptions
		PythonOptions
		GradleOptions
		BazelOptions
		DotnetOptions
		StrictOutOfSync   *string `arg:"--strict-out-of-sync"`
		DetectionDepthRaw *string `arg:"--detection-depth"`
	}

	snykFlags, buildToolArgs := argparser.SplitDoubleDash(rawFlags)
	if err := argparser.Parse(snykFlags, &args); err != nil {
		return nil, fmt.Errorf("failed to parse raw flags: %w", err)
	}

	args.RawFlags = rawFlags
	args.BuildToolArgs = buildToolArgs
	args.CLIProjectIdentity = true

	if args.DetectionDepthRaw != nil {
		depth, err := ParseDetectionDepth(*args.DetectionDepthRaw)
		if err != nil {
			return nil, err
		}
		args.DetectionDepth = depth
	}

	if args.StrictOutOfSync != nil {
		if parsed, err := strconv.ParseBool(*args.StrictOutOfSync); err == nil {
			args.AllowOutOfSync = !parsed
		}
	}

	return &SCAPluginOptions{
		Global: args.GlobalOptions,
		Python: args.PythonOptions,
		Gradle: args.GradleOptions,
		Bazel:  args.BazelOptions,
		Dotnet: args.DotnetOptions,
	}, nil
}

func (o *SCAPluginOptions) WithTargetFile(targetFile string) *SCAPluginOptions {
	o.Global.TargetFile = &targetFile
	return o
}

func (o *SCAPluginOptions) WithAllProjects(allProjects bool) *SCAPluginOptions {
	o.Global.AllProjects = allProjects
	return o
}

func (o *SCAPluginOptions) WithNoBuildIsolation(noBuildIsolation bool) *SCAPluginOptions {
	o.Python.NoBuildIsolation = noBuildIsolation
	return o
}

func (o *SCAPluginOptions) WithPythonCommand(command string) *SCAPluginOptions {
	o.Python.Command = command
	return o
}

func (o *SCAPluginOptions) WithIncludeDev(includeDev bool) *SCAPluginOptions {
	o.Global.IncludeDev = includeDev
	return o
}

func (o *SCAPluginOptions) WithRawFlags(rawflags string) *SCAPluginOptions {
	o.Global.RawFlags = append(o.Global.RawFlags, rawflags)
	return o
}

func (o *SCAPluginOptions) WithBuildToolArgs(args []string) *SCAPluginOptions {
	o.Global.BuildToolArgs = append([]string(nil), args...)
	return o
}

func (o *SCAPluginOptions) WithExclude(exclude []string) *SCAPluginOptions {
	o.Global.Exclude = append(o.Global.Exclude, exclude...)
	return o
}

func (o *SCAPluginOptions) WithExcludePaths(excludePaths []string) *SCAPluginOptions {
	o.Global.ExcludePaths = append(o.Global.ExcludePaths, excludePaths...)
	return o
}

func (o *SCAPluginOptions) WithFailFast(failFast bool) *SCAPluginOptions {
	o.Global.FailFast = failFast
	return o
}

func (o *SCAPluginOptions) WithAllowOutOfSync(allowOutOfSync bool) *SCAPluginOptions {
	o.Global.AllowOutOfSync = allowOutOfSync
	return o
}

func (o *SCAPluginOptions) WithForceSingleGraph(forceSingleGraph bool) *SCAPluginOptions {
	o.Global.ForceSingleGraph = forceSingleGraph
	return o
}

func (o *SCAPluginOptions) WithForceIncludeWorkspacePackages(forceIncludeWorkspacePackages bool) *SCAPluginOptions {
	o.Global.ForceIncludeWorkspacePackages = forceIncludeWorkspacePackages
	return o
}

func (o *SCAPluginOptions) WithProjectName(projectName string) *SCAPluginOptions {
	o.Global.ProjectName = &projectName
	return o
}

// WithDetectionDepth caps how deep --all-projects discovery walks, mirroring
// the CLI's --detection-depth. See discovery.WithMaxDepth for the semantics;
// values <= 0 leave the walk unlimited.
func (o *SCAPluginOptions) WithDetectionDepth(depth int) *SCAPluginOptions {
	o.Global.DetectionDepth = depth
	return o
}

func (o *SCAPluginOptions) WithWorkspacePackage(pkg string) *SCAPluginOptions {
	o.Global.WorkspacePackage = &pkg
	return o
}

func (o *SCAPluginOptions) WithGradleConfigurationMatching(pattern string) *SCAPluginOptions {
	o.Gradle.ConfigurationMatching = pattern
	return o
}

func (o *SCAPluginOptions) WithGradleConfigurationAttributes(attributes string) *SCAPluginOptions {
	o.Gradle.ConfigurationAttributes = attributes
	return o
}

func (o *SCAPluginOptions) WithGradleSubProject(subProject string) *SCAPluginOptions {
	o.Gradle.SubProject = subProject
	return o
}

func (o *SCAPluginOptions) WithGradleAllSubProjects(all bool) *SCAPluginOptions {
	o.Gradle.AllSubProjects = all
	return o
}

func (o *SCAPluginOptions) WithGradleInitScript(initScript string) *SCAPluginOptions {
	o.Gradle.InitScript = initScript
	return o
}

func (o *SCAPluginOptions) WithGradleSkipWrapper(skipWrapper bool) *SCAPluginOptions {
	o.Gradle.SkipWrapper = skipWrapper
	return o
}

func (o *SCAPluginOptions) WithGradleNormalizeDeps(normalizeDeps bool) *SCAPluginOptions {
	o.Gradle.NormalizeDeps = normalizeDeps
	return o
}

func (o *SCAPluginOptions) WithIncludeProvenance(includeProvenance bool) *SCAPluginOptions {
	o.Global.IncludeProvenance = includeProvenance
	return o
}

func (o *SCAPluginOptions) WithIncludeComponentMetadata(includeComponentMetadata bool) *SCAPluginOptions {
	o.Global.IncludeComponentMetadata = includeComponentMetadata
	return o
}

// WithBazelJvm sets whether the Bazel JVM dep-graph scanner should run.
func (o *SCAPluginOptions) WithBazelJvm(b bool) *SCAPluginOptions {
	o.Bazel.Jvm = b
	return o
}

// WithBazelGo sets whether the Bazel Go dep-graph scanner should run.
func (o *SCAPluginOptions) WithBazelGo(b bool) *SCAPluginOptions {
	o.Bazel.Go = b
	return o
}

// WithBazelTargetQuery sets the Bazel query used for target discovery (empty = plugin default).
func (o *SCAPluginOptions) WithBazelTargetQuery(query string) *SCAPluginOptions {
	o.Bazel.TargetQuery = query
	return o
}

// WithBazelMaxTargets caps the number of Bazel targets the resolver will
// process. 0 disables the ceiling. Not calling this leaves the plugin's safe
// default in place.
func (o *SCAPluginOptions) WithBazelMaxTargets(n int) *SCAPluginOptions {
	o.Bazel.MaxTargets = &n
	return o
}

// WithBazelPlatforms sets the target platform(s) passed to `bazel cquery
// --platforms` when resolving dependencies. Empty (the default) leaves
// resolution to the host's auto-detected platform.
func (o *SCAPluginOptions) WithBazelPlatforms(platforms string) *SCAPluginOptions {
	o.Bazel.Platforms = platforms
	return o
}

// WithPackagesFolder sets a custom location for the .NET packages/ folder,
// mirroring the CLI's --packages-folder. Empty (the default) leaves the .NET
// resolver to derive the location from each manifest's own path.
func (o *SCAPluginOptions) WithPackagesFolder(packagesFolder string) *SCAPluginOptions {
	o.Dotnet.PackagesFolder = packagesFolder
	return o
}

// WithDotnetTargetFramework narrows the .NET resolver to one target framework,
// mirroring the CLI's --dotnet-target-framework. Empty (the default) reports
// every framework an SDK-style project declares.
func (o *SCAPluginOptions) WithDotnetTargetFramework(targetFramework string) *SCAPluginOptions {
	o.Dotnet.TargetFramework = targetFramework
	return o
}

// WithAssetsProjectName reports an SDK-style project under the name recorded in
// its project.assets.json, mirroring the CLI's --assets-project-name. False (the
// default) names it after the directory holding the manifest.
func (o *SCAPluginOptions) WithAssetsProjectName(assetsProjectName bool) *SCAPluginOptions {
	o.Dotnet.AssetsProjectName = assetsProjectName
	return o
}

// WithCLIProjectIdentity reports .NET projects under the identity the legacy CLI
// gave them. See DotnetOptions.CLIProjectIdentity.
func (o *SCAPluginOptions) WithCLIProjectIdentity(cliProjectIdentity bool) *SCAPluginOptions {
	o.Dotnet.CLIProjectIdentity = cliProjectIdentity
	return o
}

// WithProjectNamePrefix prepends prefix to derived .NET project names.
// See DotnetOptions.ProjectNamePrefix. An empty prefix leaves names unchanged.
func (o *SCAPluginOptions) WithProjectNamePrefix(prefix string) *SCAPluginOptions {
	o.Dotnet.ProjectNamePrefix = prefix
	return o
}

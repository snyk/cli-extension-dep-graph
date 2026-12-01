package workflow

import "github.com/snyk/cli-extension-dep-graph/v2/pkg/configkeys"

const (
	FlagFailFast                      = configkeys.FailFast
	FlagAllProjects                   = "all-projects"
	FlagPrintOutputJsonlWithErrors    = configkeys.PrintOutputJSONLWithErrors
	FlagDev                           = "dev"
	FlagExclude                       = "exclude"
	FlagExcludePaths                  = "exclude-paths"
	FlagFile                          = "file"
	FlagDetectionDepth                = "detection-depth"
	FlagPruneRepeatedSubdependencies  = "prune-repeated-subdependencies"
	FlagMavenAggregateProject         = "maven-aggregate-project"
	FlagMavenSkipWrapper              = "maven-skip-wrapper" //nolint:gosec // Not a credential, this is a CLI flag name
	FlagScanUnmanaged                 = "scan-unmanaged"
	FlagScanAllUnmanaged              = "scan-all-unmanaged"
	FlagSubProject                    = "sub-project"
	FlagGradleSubProject              = "gradle-sub-project"
	FlagGradleNormalizeDeps           = "gradle-normalize-deps"
	FlagGradleRefreshDependencies     = "gradle-refresh-dependencies"
	FlagAllSubProjects                = "all-sub-projects"
	FlagConfigurationMatching         = "configuration-matching"
	FlagConfigurationAttributes       = "configuration-attributes"
	FlagInitScript                    = "init-script"
	FlagYarnWorkspaces                = "yarn-workspaces"
	FlagPythonCommand                 = "command"
	FlagPythonSkipUnresolved          = "skip-unresolved"
	FlagPythonPackageManager          = "package-manager"
	FlagStrictOutOfSync               = "strict-out-of-sync"
	FlagNugetAssetsProjectName        = "assets-project-name"
	FlagNugetPkgsFolder               = "packages-folder"
	FlagUnmanagedMaxDepth             = "max-depth"
	FlagIncludeProvenance             = "include-provenance"
	FlagIncludeComponentMetadata      = configkeys.IncludeComponentMetadata
	FlagUseSBOMResolution             = configkeys.UseSBOMResolution
	FlagPrintEffectiveGraph           = configkeys.EffectiveGraph
	FlagPrintEffectiveGraphWithErrors = configkeys.EffectiveGraphWithErrors
	FlagDotnetRuntimeResolution       = configkeys.DotnetRuntimeResolution
	FlagDotnetTargetFramework         = "dotnet-target-framework"
	// TODO: rename this flag to remove the uv-specific reference.
	FlagUvWorkspacePackages = "internal-uv-workspace-packages"
	FlagForceSingleGraph    = configkeys.ForceSingleGraph
)

// ConfigKeyKeepCallerGraphMode is an internal configuration key, not a CLI
// flag. See configkeys.KeepCallerGraphMode.
const ConfigKeyKeepCallerGraphMode = configkeys.KeepCallerGraphMode

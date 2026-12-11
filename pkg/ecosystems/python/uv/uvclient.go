package uv

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	clierrors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/opensource/ecosystems"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"

	scaecosystems "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
)

const (
	LockFileName            = "uv.lock"
	RequirementsTxtFileName = "requirements.txt"
	PyprojectTomlFileName   = "pyproject.toml"
	WorkspacePathProperty   = "uv:workspace:path"
	IsProjectRootProperty   = "uv:package:is_project_root"
)

type Client interface {
	ExportSBOM(inputDir string, opts *scaecosystems.SCAPluginOptions) (Sbom, error)
	// Version reports the uv binary's version, such as "0.12.5".
	Version() (string, error)
}

type client struct {
	uvBinary string
	executor cmdExecutor
}

var _ Client = (*client)(nil)

func NewClient() Client {
	return NewClientWithPath("uv")
}

func NewClientWithPath(uvBinary string) Client {
	return NewClientWithExecutor(uvBinary, &uvCmdExecutor{})
}

// NewClientWithExecutor creates a new uv client with a custom executor for testing.
func NewClientWithExecutor(uvBinary string, executor cmdExecutor) Client {
	return &client{
		uvBinary: uvBinary,
		executor: executor,
	}
}

type Sbom []byte

type WorkspacePackage struct {
	Name    string
	Version string
	Path    string // Relative path to the workspace package directory
}

// ExportSBOM exports an SBOM in CycloneDX format using uv.
func (c client) ExportSBOM(inputDir string, opts *scaecosystems.SCAPluginOptions) (Sbom, error) {
	args := []string{"export", "--format", "cyclonedx1.5", "--preview"}
	if opts.Global.AllowOutOfSync {
		args = append(args, "--frozen")
	} else {
		args = append(args, "--locked")
	}
	if shouldUseAllPackages(opts) {
		args = append(args, "--all-packages")
	}
	if !opts.Global.IncludeDev {
		args = append(args, "--no-dev")
	}
	args = append(args, opts.Global.BuildToolArgs...)
	output, err := c.executor.Execute(c.uvBinary, inputDir, args...)
	if err != nil {
		if !opts.Global.AllowOutOfSync && isOutOfSyncLockfileError(err) {
			return nil, clierrors.NewGeneralSCAFailureError(
				"uv.lock is out of sync with pyproject.toml. Run `uv lock` to update the lockfile, "+
					"or re-run with `--strict-out-of-sync=false` to test the outdated lockfile regardless.",
				snyk_errors.WithCause(err),
			)
		}
		return nil, fmt.Errorf("failed to execute uv export: %w", err)
	}

	return output, nil
}

// shouldUseAllPackages determines whether the uv plugin should use the --all-packages flag.
func shouldUseAllPackages(opts *scaecosystems.SCAPluginOptions) bool {
	return opts.Global.AllProjects ||
		opts.Global.ForceIncludeWorkspacePackages ||
		(opts.Global.WorkspacePackage != nil && *opts.Global.WorkspacePackage != "")
}

// Minimal representation of a CycloneDX SBOM.
type cycloneDXSBOM struct {
	Metadata struct {
		Component *cycloneDXComponent `json:"component"`
	} `json:"metadata"`
	Components []cycloneDXComponent `json:"components"`
}

// Minimal representation of a CycloneDX component.
type cycloneDXComponent struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
}

// Parses and validates the SBOM JSON.
// Returns the parsed struct or an error if parsing or validation fails.
func parseAndValidateSBOM(sbomData Sbom) (*cycloneDXSBOM, error) {
	var sbom cycloneDXSBOM

	if err := json.Unmarshal(sbomData, &sbom); err != nil {
		return nil, ecosystems.NewUnprocessableFileError(
			fmt.Sprintf("Failed to parse SBOM JSON: %v", err),
			snyk_errors.WithCause(err),
		)
	}

	if sbom.Metadata.Component == nil {
		return nil, ecosystems.NewUnprocessableFileError(
			"SBOM missing root component at metadata.component - uv project may be missing a root package",
		)
	}

	if sbom.Metadata.Component.Name == "" {
		return nil, ecosystems.NewUnprocessableFileError(
			"SBOM root component missing name - invalid SBOM structure",
		)
	}

	return &sbom, nil
}

func extractMetadata(sbom *cycloneDXSBOM) *sbomMetadata {
	return &sbomMetadata{
		PackageManager: "uv",
		Name:           sbom.Metadata.Component.Name,
		Version:        sbom.Metadata.Component.Version,
	}
}

func extractWorkspacePackages(sbom *cycloneDXSBOM) []WorkspacePackage {
	var workspacePackages []WorkspacePackage
	for _, component := range sbom.Components {
		for _, prop := range component.Properties {
			if prop.Name == WorkspacePathProperty {
				workspacePackages = append(workspacePackages, WorkspacePackage{
					Name:    component.Name,
					Version: component.Version,
					Path:    prop.Value,
				})
				break // Should only have one workspace property per component
			}
		}
	}

	return workspacePackages
}

// hasProjectRoot checks whether any component (including the root metadata component) in the SBOM
// has the property indicating it is a project root. In a virtual uv workspace there is no root
// project, so this returns false.
func hasProjectRoot(sbom *cycloneDXSBOM) bool {
	if componentIsProjectRoot(sbom.Metadata.Component) {
		return true
	}
	for i := range sbom.Components {
		if componentIsProjectRoot(&sbom.Components[i]) {
			return true
		}
	}
	return false
}

func componentIsProjectRoot(component *cycloneDXComponent) bool {
	if component == nil {
		return false
	}
	for _, prop := range component.Properties {
		if prop.Name == IsProjectRootProperty && prop.Value == "true" {
			return true
		}
	}
	return false
}

// Matches uv's error message when the lockfile is out of date.
// Needed to distinguish sync failures from unrelated executor errors (e.g. binary not found).
func isOutOfSyncLockfileError(err error) bool {
	var catalogErr snyk_errors.Error
	if errors.As(err, &catalogErr) {
		if isOutOfSyncLockfileMessage(catalogErr.Detail) {
			return true
		}
	}

	return isOutOfSyncLockfileMessage(err.Error())
}

func isOutOfSyncLockfileMessage(errMsg string) bool {
	errMsg = strings.ToLower(errMsg)
	return strings.Contains(errMsg, "lockfile") && strings.Contains(errMsg, "needs to be updated")
}

// uvVersionLine matches uv's own `uv X.Y.Z` line, on any line of the output,
// so that a version in a shim's warning line (`mise WARN 2026.1.3 ...`) is
// never taken for uv's. A prerelease such as 0.12.5-alpha.1 reads as its base
// version, 0.12.5.
var uvVersionLine = regexp.MustCompile(`(?m)^uv (\d+\.\d+\.\d+)`)

// Version reports the uv binary's version, such as "0.12.5". Resolver
// metadata carries it, so that support for old uv versions can be dropped on
// evidence of who still runs them.
func (c client) Version() (string, error) {
	output, err := c.executor.VersionOutput(c.uvBinary)
	if err != nil {
		return "", fmt.Errorf("reading the uv version: %w", err)
	}
	matches := uvVersionLine.FindStringSubmatch(string(output))
	if matches == nil {
		return "", fmt.Errorf("unable to parse uv version from output: %q", strings.TrimSpace(string(output)))
	}
	return matches[1], nil
}

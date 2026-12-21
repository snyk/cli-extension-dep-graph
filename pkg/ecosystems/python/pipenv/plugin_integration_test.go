//go:build integration && python
// +build integration,python

package pipenv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	snykerrors "github.com/snyk/error-catalog-golang-public/snyk_errors"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/metadata"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/python/pip"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/scatest"
)

// PluginTestCase defines a test case for the plugin.
type PluginTestCase struct {
	Fixture string                       // Fixture directory name
	Options *ecosystems.SCAPluginOptions // Plugin options
}

// TestPlugin_BuildDepGraphsFromDir tests the plugin with various fixtures.
func TestPipenvPlugin_BuildDepGraphsFromDir(t *testing.T) {
	// Get Python version once for all tests
	pythonVersion, err := getPythonMajorMinorVersion()
	if err != nil {
		t.Logf("Warning: failed to get Python version: %v", err)
		pythonVersion = ""
	}

	tests := map[string]PluginTestCase{
		"single_requirements_at_root":        {Fixture: "simple", Options: ecosystems.NewPluginOptions()},
		"dev_deps":                           {Fixture: "simple-with-dev-deps", Options: ecosystems.NewPluginOptions().WithIncludeDev(true)},
		"with_version_specifiers":            {Fixture: "with-version-specifiers", Options: ecosystems.NewPluginOptions()},
		"with_extras":                        {Fixture: "with-extras", Options: ecosystems.NewPluginOptions()},
		"os_specific_requirements":           {Fixture: "os-specific", Options: ecosystems.NewPluginOptions()},
		"git_references":                     {Fixture: "git-references", Options: ecosystems.NewPluginOptions()},
		"multiple_requirements_all_projects": {Fixture: "multi-requirements", Options: ecosystems.NewPluginOptions().WithAllProjects(true)},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			// Get fixture path
			fixturePath := filepath.Join("..", "..", "testdata", "fixtures", "python", tc.Fixture)
			absPath, err := filepath.Abs(fixturePath)
			require.NoError(t, err, "failed to get absolute path for fixture")

			// Run plugin
			plugin := Plugin{}
			results, err := scatest.Run(ctx, plugin, logger.Nop(), absPath, tc.Options)
			require.NoError(t, err, "BuildDepGraphsFromDir should not return error")

			// Load and compare expected output
			expectedPath := getExpectedOutputPath(t, fixturePath, pythonVersion)
			require.NotEmpty(t, expectedPath, "no expected output file found for fixture %s", tc.Fixture)

			expected, err := loadExpectedResults(expectedPath)
			require.NoError(t, err, "failed to load expected output from %s", expectedPath)

			assertResultsMatchExpected(t, results, expected, tc.Fixture)
		})
	}
}

// TestPlugin_BuildToolArgs shows arguments after -- reach pip: --no-deps
// leaves only the Pipfile's own packages.
func TestPlugin_BuildToolArgs(t *testing.T) {
	absPath, err := filepath.Abs(filepath.Join("..", "..", "testdata", "fixtures", "python", "simple"))
	require.NoError(t, err)

	results, err := scatest.Run(context.Background(), Plugin{}, logger.Nop(), absPath,
		ecosystems.NewPluginOptions().WithBuildToolArgs([]string{"--no-deps"}))
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)

	names := make([]string, 0, len(results[0].DepGraph.Pkgs))
	for _, p := range results[0].DepGraph.Pkgs {
		names = append(names, p.Info.Name)
	}
	assert.ElementsMatch(t, []string{"simple", "requests"}, names)
}

// TestPlugin_Concurrency tests that concurrent execution works correctly.
func TestPlugin_Concurrency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// Get Python version
	pythonVersion, err := getPythonMajorMinorVersion()
	if err != nil {
		t.Logf("Warning: failed to get Python version: %v", err)
		pythonVersion = ""
	}

	fixturePath := filepath.Join("..", "..", "testdata", "fixtures", "python", "multi-requirements")
	absPath, err := filepath.Abs(fixturePath)
	require.NoError(t, err)

	plugin := Plugin{}
	options := ecosystems.NewPluginOptions().WithAllProjects(true)

	// Load expected output once
	expectedPath := getExpectedOutputPath(t, fixturePath, pythonVersion)
	require.NotEmpty(t, expectedPath, "no expected output file found")
	expected, err := loadExpectedResults(expectedPath)
	require.NoError(t, err)

	// Run multiple times to test race conditions
	for i := 0; i < 5; i++ {
		results, err := scatest.Run(ctx, plugin, logger.Nop(), absPath, options)
		require.NoError(t, err, "iteration %d failed", i)
		assertResultsMatchExpected(t, results, expected, "multi-requirements")
	}
}

// TestPlugin_BuildDepGraphsFromDir_PipErrors verifies that pip failures for different
// requirements fixtures are surfaced as catalog errors on the SCAResult rather than
// failing the whole plugin call.
func TestPlugin_BuildDepGraphsFromDir_PipErrors(t *testing.T) {
	pythonVersion, err := getPythonMajorMinorVersion()
	if err != nil {
		t.Logf("Warning: failed to get Python version: %v", err)
		pythonVersion = ""
	}

	tests := map[string]struct {
		fixture               string
		expectedCode          string
		expectedDetailSnippet string
	}{
		"invalid_syntax": {
			fixture:               "invalid-syntax",
			expectedCode:          "SNYK-OS-PYTHON-0005",
			expectedDetailSnippet: "Invalid syntax in requirements file",
		},
		"missing_lock": {
			fixture:               "empty",
			expectedCode:          "SNYK-PR-CHECK-0002",
			expectedDetailSnippet: "Pipfile.lock not found",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			fixturePath := filepath.Join("..", "..", "testdata", "fixtures", "python", tc.fixture)
			absPath, err := filepath.Abs(fixturePath)
			require.NoError(t, err, "failed to get absolute path for fixture")

			plugin := Plugin{}
			results, err := scatest.Run(ctx, plugin, logger.Nop(), absPath, ecosystems.NewPluginOptions())

			require.NoError(t, err, "BuildDepGraphsFromDir should not return error")

			require.Len(t, results, 1, "expected a single result for fixture %s", tc.fixture)
			pipenvResult := results[0]

			// Basic metadata expectations
			assert.Equal(t, "Pipfile", pipenvResult.ProjectDescriptor.GetTargetFile())
			if pythonVersion != "" && pipenvResult.ProjectDescriptor.Identity.TargetRuntime != nil {
				assert.Contains(t, *pipenvResult.ProjectDescriptor.Identity.TargetRuntime, fmt.Sprintf("python@%s", pythonVersion))
			}

			assert.Nil(t, pipenvResult.DepGraph, "dep graph should be nil for pip error fixture %s", tc.fixture)
			require.Error(t, pipenvResult.Error, "expected an error on the result for fixture %s", tc.fixture)

			var catalogErr snykerrors.Error
			require.True(t, errors.As(pipenvResult.Error, &catalogErr), "error should be a catalog error")
			assert.Equal(t, tc.expectedCode, catalogErr.ErrorCode)
			assert.Contains(t, catalogErr.Detail, tc.expectedDetailSnippet)
		})
	}
}

// getExpectedOutputPath returns the path to the expected output file
// Tries version-specific file first (e.g., expected_plugin_3.11.json),
// then falls back to expected_plugin.json
func getExpectedOutputPath(t *testing.T, fixturePath, pythonVersion string) string {
	t.Helper()

	// Try version-specific file first (for fixtures like env-markers)
	if pythonVersion != "" {
		versionSpecificPath := filepath.Join(fixturePath, fmt.Sprintf("expected_plugin_%s.json", pythonVersion))
		if _, err := os.Stat(versionSpecificPath); err == nil {
			return versionSpecificPath
		}
	}

	// Fall back to generic file
	genericPath := filepath.Join(fixturePath, "expected_plugin.json")
	if _, err := os.Stat(genericPath); err == nil {
		return genericPath
	}

	return ""
}

// assertResultsMatchExpected compares actual results against expected output by comparing JSON representations.
// This is necessary because the depgraph.DepGraph type has internal unexported fields that are populated
// when building via the builder but not when deserializing from JSON.
func assertResultsMatchExpected(t *testing.T, actual, expected []ecosystems.SCAResult, fixtureName string) {
	t.Helper()

	require.Len(t, actual, len(expected), "[%s] result count mismatch", fixtureName)

	// Sort both by first direct dependency name for consistent comparison
	// This is more reliable than TargetFile since pip uses requirements.txt paths
	// while pipenv uses Pipfile paths
	sortActual := make([]ecosystems.SCAResult, len(actual))
	copy(sortActual, actual)
	sort.Slice(sortActual, func(i, j int) bool {
		return getFirstDirectDep(sortActual[i]) < getFirstDirectDep(sortActual[j])
	})

	sortExpected := make([]ecosystems.SCAResult, len(expected))
	copy(sortExpected, expected)
	sort.Slice(sortExpected, func(i, j int) bool {
		return getFirstDirectDep(sortExpected[i]) < getFirstDirectDep(sortExpected[j])
	})

	// Validate and sync ResolverMetadata before comparison
	for i := range sortActual {
		// Validate ResolverMetadata is properly populated
		require.NotNil(t, sortActual[i].ResolverMetadata, "[%s] ResolverMetadata should not be nil", fixtureName)
		assert.Equal(t, "pipenv", sortActual[i].ResolverMetadata.PluginName, "[%s] PluginName should be 'pipenv'", fixtureName)

		// Validate pythonVersion is present (should be non-empty if available)
		if pythonVersion, exists := sortActual[i].ResolverMetadata.VersionBuildInfo[metadata.PythonVersion]; exists {
			assert.NotEmpty(t, pythonVersion, "[%s] pythonVersion should not be empty if present", fixtureName)
		}

		// Null out fields that aren't part of golden files.
		sortActual[i].ResolverMetadata = nil
		sortActual[i].ProcessedFiles = nil
	}

	// Sync fields that vary between pip and pipenv (allows sharing fixtures)
	for i := range sortExpected {
		sortExpected[i].ProjectDescriptor.Identity.TargetRuntime = sortActual[i].ProjectDescriptor.Identity.TargetRuntime
		sortExpected[i].ProjectDescriptor.Identity.TargetFile = sortActual[i].ProjectDescriptor.Identity.TargetFile
		sortActual[i].ProjectDescriptor.Identity.ProjectType = "" // Clear type since fixtures are shared
		if sortExpected[i].DepGraph != nil && sortActual[i].DepGraph != nil {
			sortExpected[i].DepGraph.PkgManager = sortActual[i].DepGraph.PkgManager
		}
		sortActual[i].Error = nil // Error field isn't in expected JSON

		// Ensure expected ResolverMetadata is also nil for comparison
		sortExpected[i].ResolverMetadata = nil
	}

	// Compare by JSON representation to ignore internal unexported fields in depgraph.DepGraph
	actualJSON, err := json.Marshal(sortActual)
	require.NoError(t, err, "[%s] failed to marshal actual results", fixtureName)

	expectedJSON, err := json.Marshal(sortExpected)
	require.NoError(t, err, "[%s] failed to marshal expected results", fixtureName)

	resolvedExpectedJSON, err := resolveWildcardVersions(expectedJSON, actualJSON)
	require.NoError(t, err, "[%s] failed to resolve wildcard versions", fixtureName)

	assert.JSONEq(t, string(resolvedExpectedJSON), string(actualJSON), "[%s] results mismatch", fixtureName)
}

// getFirstDirectDep returns the name of the first direct dependency in the graph for sorting purposes.
// This provides a stable sort key that's consistent between pip and pipenv results.
func getFirstDirectDep(result ecosystems.SCAResult) string {
	if result.DepGraph == nil || len(result.DepGraph.Graph.Nodes) == 0 {
		return ""
	}
	for _, node := range result.DepGraph.Graph.Nodes {
		if node.NodeID == "root-node" && len(node.Deps) > 0 {
			return node.Deps[0].NodeID
		}
	}
	return ""
}

// loadExpectedResults loads expected SCA results from a JSON file
func loadExpectedResults(path string) ([]ecosystems.SCAResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var expected []ecosystems.SCAResult
	if err := json.Unmarshal(data, &expected); err != nil {
		return nil, err
	}

	return expected, nil
}

// resolveWildcardVersions substitutes wildcard versions ("*") in expectedJSON with the actual
// resolved versions from actualJSON. Each result's wildcards are resolved independently using
// that result's actual packages, so results from different requirements files don't interfere.
func resolveWildcardVersions(expectedJSON, actualJSON []byte) ([]byte, error) {
	var actualResults []any
	if err := json.Unmarshal(actualJSON, &actualResults); err != nil {
		return nil, fmt.Errorf("failed to unmarshal actual results: %w", err)
	}

	var expectedResults []any
	if err := json.Unmarshal(expectedJSON, &expectedResults); err != nil {
		return nil, fmt.Errorf("failed to unmarshal expected results: %w", err)
	}

	if len(actualResults) != len(expectedResults) {
		return expectedJSON, nil
	}

	for i := range expectedResults {
		actualResult, ok := actualResults[i].(map[string]any)
		if !ok {
			continue
		}
		expectedResult, ok := expectedResults[i].(map[string]any)
		if !ok {
			continue
		}
		nameToVersion := extractNameVersionMap(actualResult)
		substituteWildcards(expectedResult, nameToVersion)
	}

	resolved, err := json.Marshal(expectedResults)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal resolved expected: %w", err)
	}
	return resolved, nil
}

func extractNameVersionMap(result map[string]any) map[string]string {
	nameToVersion := make(map[string]string)
	depGraph, ok := result["depGraph"].(map[string]any)
	if !ok {
		return nameToVersion
	}
	pkgs, ok := depGraph["pkgs"].([]any)
	if !ok {
		return nameToVersion
	}
	for _, pkg := range pkgs {
		pkgMap, ok := pkg.(map[string]any)
		if !ok {
			continue
		}
		id, ok := pkgMap["id"].(string)
		if !ok {
			continue
		}
		atIdx := strings.LastIndex(id, "@")
		if atIdx < 0 {
			continue
		}
		nameToVersion[id[:atIdx]] = id[atIdx+1:]
	}
	return nameToVersion
}

func substituteWildcards(v any, nameToVersion map[string]string) {
	switch node := v.(type) {
	case map[string]any:
		if version, ok := node["version"].(string); ok && version == "*" {
			if name, ok := node["name"].(string); ok {
				if actual, found := nameToVersion[name]; found {
					node["version"] = actual
				}
			}
		}
		for _, key := range []string{"id", "nodeId", "pkgId"} {
			if s, ok := node[key].(string); ok {
				if idx := strings.Index(s, "@*"); idx >= 0 {
					name := s[:idx]
					suffix := s[idx+2:]
					if actual, found := nameToVersion[name]; found {
						node[key] = name + "@" + actual + suffix
					}
				}
			}
		}
		for _, val := range node {
			substituteWildcards(val, nameToVersion)
		}
	case []any:
		for _, item := range node {
			substituteWildcards(item, nameToVersion)
		}
	}
}

// getPythonMajorMinorVersion returns the Python version as "X.Y" (e.g., "3.11")
func getPythonMajorMinorVersion() (string, error) {
	version, err := pip.GetPythonVersion()
	if err != nil {
		return "", err
	}

	// Parse version string like "3.11.5" -> "3.11" or "3.14" -> "3.14"
	var major, minor, patch int
	n, err := fmt.Sscanf(version, "%d.%d.%d", &major, &minor, &patch)
	if err != nil && n < 2 {
		return "", fmt.Errorf("failed to parse Python version %s: %w", version, err)
	}

	return fmt.Sprintf("%d.%d", major, minor), nil
}

// Real pip must read a path holding PEP 508 and URL delimiters as one direct
// reference: unescaped, ";" starts a marker and " " ends the URL.
func TestPipenvPlugin_LocalPathWithDelimiters(t *testing.T) {
	dir := t.TempDir()
	for name, sub := range map[string]string{"semipkg": "a;b", "spacepkg": "x @y", "pluspkg": "p+q&r", "pctpkg": "pct%41"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub, name), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, sub, name, "__init__.py"), nil, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, sub, "setup.py"),
			[]byte("from setuptools import setup\nsetup(name='"+name+"', version='0.1', packages=['"+name+"'])\n"), 0o600))
	}
	pipfile := "[packages]\nsemipkg = {path = \"./a;b\"}\nspacepkg = {path = \"./x @y\"}\n" +
		"pluspkg = {path = \"./p+q&r\"}\npctpkg = {path = \"./pct%41\"}\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Pipfile"), []byte(pipfile), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Pipfile.lock"), []byte(`{"_meta":{},"default":{},"develop":{}}`), 0o600))

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	results, err := scatest.Run(ctx, Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions().WithIncludeComponentMetadata(true))
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)

	var pkgs []string
	for _, p := range results[0].DepGraph.Pkgs {
		pkgs = append(pkgs, p.ID)
	}
	assert.Subset(t, pkgs, []string{"semipkg@0.1", "spacepkg@0.1", "pluspkg@0.1", "pctpkg@0.1"})
}

// Without component metadata, a Pipfile path entry is built from
// disk rather than resolved by name from PyPI, where utils is an unrelated
// package. A missing one (isolated builds) is left out and the project still
// resolves.
func TestPipenvPlugin_LocalPathEntryWithoutComponentMetadata(t *testing.T) {
	for _, present := range []bool{true, false} {
		t.Run(fmt.Sprintf("present=%v", present), func(t *testing.T) {
			dir := t.TempDir()
			if present {
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "utils", "utils"), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "utils", "utils", "__init__.py"), nil, 0o600))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "utils", "setup.py"),
					[]byte("from setuptools import setup\nsetup(name='utils', version='0.0.1', packages=['utils'])\n"), 0o600))
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Pipfile"),
				[]byte("[packages]\nutils = {path = \"./utils\", editable = true}\nsix = \"==1.16.0\"\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Pipfile.lock"),
				[]byte(`{"_meta":{},"default":{"utils":{"editable":true,"path":"./utils"},"six":{"version":"==1.16.0"}},"develop":{}}`), 0o600))

			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			results, err := scatest.Run(ctx, Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)

			var pkgs []string
			for _, p := range results[0].DepGraph.Pkgs {
				if p.ID != results[0].DepGraph.GetRootPkg().ID {
					pkgs = append(pkgs, p.ID)
				}
			}
			want := []string{"six@1.16.0"}
			if present {
				want = append(want, "utils@0.0.1")
			}
			assert.ElementsMatch(t, want, pkgs)
		})
	}
}

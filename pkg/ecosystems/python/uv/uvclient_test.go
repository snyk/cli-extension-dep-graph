package uv

import (
	"errors"
	"testing"

	clierrors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
)

type mockCmdExecutor struct {
	executeFunc func(binary, dir string, args ...string) ([]byte, error)
	versionFunc func(binary string) ([]byte, error)
}

func (m *mockCmdExecutor) VersionOutput(binary string) ([]byte, error) {
	if m.versionFunc != nil {
		return m.versionFunc(binary)
	}
	return []byte("uv 0.12.22\n"), nil
}

func (m *mockCmdExecutor) Execute(binary, dir string, args ...string) ([]byte, error) {
	if m.executeFunc != nil {
		return m.executeFunc(binary, dir, args...)
	}
	return []byte(`{"mock":"sbom"}`), nil
}

func TestUVClient_ExportSBOM_Success(t *testing.T) {
	validSBOM := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {
			"component": {
				"type": "library",
				"bom-ref": "test-project-1",
				"name": "test-project",
				"version": "1.2.3"
			}
		}
	}`

	callCount := 0
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(binary, dir string, args ...string) ([]byte, error) {
			callCount++
			assert.Equal(t, "/path/to/uv", binary)
			assert.Equal(t, "/test/dir", dir)
			assert.Equal(t, []string{"export", "--format", "cyclonedx1.5", "--preview", "--locked", "--no-dev"}, args)
			return []byte(validSBOM), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions())

	assert.NoError(t, err)
	require.NotNil(t, result)
	assert.JSONEq(t, validSBOM, string(result))
	assert.Equal(t, 1, callCount)
}

func TestUVClient_ExportSBOM_BuildToolArgsLast(t *testing.T) {
	var gotArgs []string
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(_, _ string, args ...string) ([]byte, error) {
			gotArgs = args
			return []byte(`{"bomFormat":"CycloneDX"}`), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	_, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions().WithBuildToolArgs([]string{"--offline", "--extra", "x"}))

	require.NoError(t, err)
	assert.Equal(t, []string{"export", "--format", "cyclonedx1.5", "--preview", "--locked", "--no-dev", "--offline", "--extra", "x"}, gotArgs)
}

func TestUVClient_ExportSBOM_AllProjects(t *testing.T) {
	validSBOM := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {
			"component": {
				"type": "library",
				"bom-ref": "test-project-1",
				"name": "test-project",
				"version": "1.2.3"
			}
		}
	}`

	callCount := 0
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(binary, dir string, args ...string) ([]byte, error) {
			callCount++
			assert.Equal(t, "/path/to/uv", binary)
			assert.Equal(t, "/test/dir", dir)
			assert.Equal(t, []string{"export", "--format", "cyclonedx1.5", "--preview", "--locked", "--all-packages", "--no-dev"}, args)
			return []byte(validSBOM), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions().WithAllProjects(true))

	assert.NoError(t, err)
	require.NotNil(t, result)
	assert.JSONEq(t, validSBOM, string(result))
	assert.Equal(t, 1, callCount)
}

func TestUVClient_ExportSBOM_UvWorkspacePackages(t *testing.T) {
	validSBOM := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {
			"component": {
				"type": "library",
				"bom-ref": "test-project-1",
				"name": "test-project",
				"version": "1.2.3"
			}
		}
	}`

	callCount := 0
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(binary, dir string, args ...string) ([]byte, error) {
			callCount++
			assert.Equal(t, "/path/to/uv", binary)
			assert.Equal(t, "/test/dir", dir)
			assert.Equal(t, []string{"export", "--format", "cyclonedx1.5", "--preview", "--locked", "--all-packages", "--no-dev"}, args)
			return []byte(validSBOM), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions().WithForceIncludeWorkspacePackages(true))

	assert.NoError(t, err)
	require.NotNil(t, result)
	assert.JSONEq(t, validSBOM, string(result))
	assert.Equal(t, 1, callCount)
}

func TestUVClient_ExportSBOM_WorkspacePackage(t *testing.T) {
	validSBOM := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {
			"component": {
				"type": "library",
				"bom-ref": "package-b-1@0.1.0",
				"name": "package-b",
				"version": "0.1.0",
				"properties": [
					{"name": "uv:package:is_project_root", "value": "true"}
				]
			}
		}
	}`

	callCount := 0
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(binary, dir string, args ...string) ([]byte, error) {
			callCount++
			assert.Equal(t, "/path/to/uv", binary)
			assert.Equal(t, "/test/dir", dir)
			assert.Equal(t, []string{"export", "--format", "cyclonedx1.5", "--preview", "--locked", "--all-packages", "--no-dev"}, args)
			return []byte(validSBOM), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions().WithWorkspacePackage("package-b"))

	assert.NoError(t, err)
	require.NotNil(t, result)
	assert.JSONEq(t, validSBOM, string(result))
	assert.Equal(t, 1, callCount)
}

func TestUVClient_ExportSBOM_DevTrue_OmitsNoDevFlag(t *testing.T) {
	validSBOM := `{"metadata": {"component": {"name": "test", "version": "1.0.0"}}}`

	mockExecutor := &mockCmdExecutor{
		executeFunc: func(_, _ string, args ...string) ([]byte, error) {
			for _, arg := range args {
				assert.NotEqual(t, "--no-dev", arg, "args should not contain --no-dev when Dev is true")
			}
			return []byte(validSBOM), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	_, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions().WithIncludeDev(true))

	assert.NoError(t, err)
}

func TestUVClient_ExportSBOM_AllowOutOfSync_UsesFrozenFlag(t *testing.T) {
	validSBOM := `{"metadata": {"component": {"name": "test", "version": "1.0.0"}}}`

	mockExecutor := &mockCmdExecutor{
		executeFunc: func(_, _ string, args ...string) ([]byte, error) {
			for _, arg := range args {
				assert.NotEqual(t, "--locked", arg, "args should not contain --locked when allow out of sync is enabled")
			}
			assert.Contains(t, args, "--preview")
			assert.Contains(t, args, "--frozen")
			return []byte(validSBOM), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	_, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions().WithAllowOutOfSync(true))

	assert.NoError(t, err)
}

func TestUVClient_ExportSBOM_OutOfSyncLockfile_ReturnsFriendlyError(t *testing.T) {
	callCount := 0
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(_, _ string, args ...string) ([]byte, error) {
			callCount++
			assert.Equal(t, []string{"export", "--format", "cyclonedx1.5", "--preview", "--locked", "--no-dev"}, args)
			return nil, clierrors.NewGeneralSCAFailureError(
				"failed to execute uv export command: exit status 2\nstdout: \nstderr: error: the lockfile at `uv.lock` needs to be updated, but `--locked` was provided",
			)
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions())

	require.Error(t, err)
	assert.Nil(t, result)
	var catalogErr snyk_errors.Error
	require.True(t, errors.As(err, &catalogErr), "error should be a catalog error")
	assert.Contains(t, catalogErr.Detail, "uv.lock is out of sync with pyproject.toml")
	assert.Contains(t, catalogErr.Detail, "uv lock")
	assert.Equal(t, 1, callCount)
}

func TestUVClient_ExportSBOM_NonOutOfSyncExportError_ReturnsOriginalError(t *testing.T) {
	expectedErr := errors.New("uv binary not found in PATH")
	callCount := 0
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(_, _ string, args ...string) ([]byte, error) {
			callCount++
			assert.Equal(t, []string{"export", "--format", "cyclonedx1.5", "--preview", "--locked", "--no-dev"}, args)
			return nil, expectedErr
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions())

	require.Error(t, err)
	assert.ErrorIs(t, err, expectedErr)
	assert.Nil(t, result)
	assert.Equal(t, 1, callCount)
}

func TestUVClient_ExportSBOM_Error(t *testing.T) {
	expectedErr := errors.New("command failed")
	mockExecutor := &mockCmdExecutor{
		executeFunc: func(_, _ string, _ ...string) ([]byte, error) {
			return nil, expectedErr
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions())

	require.Error(t, err)
	assert.ErrorIs(t, err, expectedErr)
	assert.Nil(t, result)
}

func TestUVClient_ExportSBOM_InvalidSBOM(t *testing.T) {
	// ExportSBOM no longer validates SBOMs - validation happens in buildFindings
	// This test verifies that ExportSBOM returns invalid SBOM without error
	invalidSBOM := `{
		"bomFormat": "CycloneDX",
		"metadata": {}
	}`

	mockExecutor := &mockCmdExecutor{
		executeFunc: func(_, _ string, _ ...string) ([]byte, error) {
			return []byte(invalidSBOM), nil
		},
	}

	client := NewClientWithExecutor("/path/to/uv", mockExecutor)
	result, err := client.ExportSBOM("/test/dir", ecosystems.NewPluginOptions())

	// ExportSBOM should succeed - validation happens later in buildFindings
	assert.NoError(t, err)
	assert.NotNil(t, result)
	assert.JSONEq(t, invalidSBOM, string(result))
}

func TestExtractMetadata_Success(t *testing.T) {
	tests := []struct {
		name            string
		sbom            string
		expectedName    string
		expectedVersion string
	}{
		{
			name: "valid SBOM with full component",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"metadata": {
					"component": {
						"type": "library",
						"name": "test-project",
						"version": "1.0.0",
						"bom-ref": "test-project-1"
					}
				}
			}`,
			expectedName:    "test-project",
			expectedVersion: "1.0.0",
		},
		{
			name: "valid SBOM with minimal component",
			sbom: `{
				"metadata": {
					"component": {
						"name": "my-project",
						"version": "0.1.0"
					}
				}
			}`,
			expectedName:    "my-project",
			expectedVersion: "0.1.0",
		},
		{
			name: "component without version",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"metadata": {
					"component": {
						"name": "project-no-version"
					}
				}
			}`,
			expectedName:    "project-no-version",
			expectedVersion: "",
		},
		{
			name: "component with empty version string",
			sbom: `{
				"metadata": {
					"component": {
						"name": "project-empty-version",
						"version": ""
					}
				}
			}`,
			expectedName:    "project-empty-version",
			expectedVersion: "",
		},
		{
			name: "component with additional fields",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"metadata": {
					"component": {
						"type": "application",
						"name": "complex-project",
						"version": "3.0.0",
						"bom-ref": "pkg:pypi/complex-project@3.0.0",
						"description": "A complex project",
						"licenses": []
					}
				}
			}`,
			expectedName:    "complex-project",
			expectedVersion: "3.0.0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom, err := parseAndValidateSBOM([]byte(tt.sbom))
			require.NoError(t, err)
			require.NotNil(t, sbom)

			metadata := extractMetadata(sbom)
			assert.Equal(t, "uv", metadata.PackageManager)
			assert.Equal(t, tt.expectedName, metadata.Name)
			assert.Equal(t, tt.expectedVersion, metadata.Version)
		})
	}
}

func TestExtractMetadata_MissingComponent(t *testing.T) {
	tests := []struct {
		name               string
		sbom               string
		expectedErrMessage string
	}{
		{
			name: "missing component field",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"metadata": {
					"timestamp": "2025-11-17T16:20:47.525804000Z"
				}
			}`,
			expectedErrMessage: "SBOM missing root component at metadata.component",
		},
		{
			name: "missing metadata",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5"
			}`,
			expectedErrMessage: "SBOM missing root component at metadata.component",
		},
		{
			name: "component with empty name",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"metadata": {
					"component": {
						"name": "",
						"version": "1.0.0"
					}
				}
			}`,
			expectedErrMessage: "SBOM root component missing name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom, err := parseAndValidateSBOM([]byte(tt.sbom))
			assert.Nil(t, sbom)
			require.Error(t, err)
			var catalogErr snyk_errors.Error
			assert.True(t, errors.As(err, &catalogErr), "error should be a catalog error")
			assert.Contains(t, catalogErr.Detail, tt.expectedErrMessage)
		})
	}
}

func TestExtractMetadata_InvalidJSON(t *testing.T) {
	tests := []struct {
		name           string
		sbom           string
		expectedErrMsg string
	}{
		{
			name:           "invalid json",
			sbom:           "invalid json",
			expectedErrMsg: "Failed to parse SBOM JSON",
		},
		{
			name:           "malformed json - missing closing brace",
			sbom:           `{"metadata": {`,
			expectedErrMsg: "Failed to parse SBOM JSON",
		},
		{
			name:           "null",
			sbom:           "null",
			expectedErrMsg: "SBOM missing root component",
		},
		{
			name:           "empty object",
			sbom:           "{}",
			expectedErrMsg: "SBOM missing root component",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom, err := parseAndValidateSBOM([]byte(tt.sbom))
			assert.Nil(t, sbom)
			require.Error(t, err)
			var catalogErr snyk_errors.Error
			assert.True(t, errors.As(err, &catalogErr), "error should be a catalog error")
			assert.Contains(t, catalogErr.Detail, tt.expectedErrMsg)
		})
	}
}

func TestHasProjectRoot(t *testing.T) {
	tests := []struct {
		name     string
		sbom     string
		expected bool
	}{
		{
			name: "root component has is_project_root property (single project)",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"version": 1,
				"metadata": {
					"tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.10.9"}],
					"component": {
						"type": "library",
						"bom-ref": "seeds-1@1.0.0",
						"name": "seeds",
						"version": "1.0.0",
						"properties": [
							{"name": "uv:package:is_project_root", "value": "true"}
						]
					}
				},
				"components": [
					{
						"type": "library",
						"bom-ref": "django-2@3.1",
						"name": "django",
						"version": "3.1",
						"purl": "pkg:pypi/django@3.1"
					}
				]
			}`,
			expected: true,
		},
		{
			name: "non-root component has is_project_root property (workspace member)",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"version": 1,
				"metadata": {
					"tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.10.9"}],
					"component": {
						"type": "library",
						"bom-ref": "uv-workspace-3",
						"name": "uv-workspace",
						"properties": [
							{"name": "uv:package:is_synthetic_root", "value": "true"}
						]
					}
				},
				"components": [
					{
						"type": "library",
						"bom-ref": "albatross-1@0.1.0",
						"name": "albatross",
						"version": "0.1.0",
						"properties": [
							{"name": "uv:package:is_project_root", "value": "true"},
							{"name": "uv:workspace:path", "value": "packages/albatross"}
						]
					}
				]
			}`,
			expected: true,
		},
		{
			name: "no component has is_project_root property (virtual workspace)",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"version": 1,
				"metadata": {
					"tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.10.9"}],
					"component": {
						"type": "library",
						"bom-ref": "uv-workspace-3",
						"name": "uv-workspace",
						"properties": [
							{"name": "uv:package:is_synthetic_root", "value": "true"}
						]
					}
				},
				"components": [
					{
						"type": "library",
						"bom-ref": "albatross-1@0.1.0",
						"name": "albatross",
						"version": "0.1.0",
						"properties": [
							{"name": "uv:workspace:path", "value": "packages/albatross"}
						]
					}
				]
			}`,
			expected: false,
		},
		{
			name: "is_project_root property with value false",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"version": 1,
				"metadata": {
					"tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.10.9"}],
					"component": {
						"type": "library",
						"bom-ref": "seeds-1@1.0.0",
						"name": "seeds",
						"version": "1.0.0",
						"properties": [
							{"name": "uv:package:is_project_root", "value": "false"}
						]
					}
				},
				"components": []
			}`,
			expected: false,
		},
		{
			name: "no properties at all",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"version": 1,
				"metadata": {
					"tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.10.9"}],
					"component": {
						"type": "library",
						"bom-ref": "seeds-1@1.0.0",
						"name": "seeds",
						"version": "1.0.0"
					}
				},
				"components": []
			}`,
			expected: false,
		},
		{
			name: "empty components list with root having is_project_root",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"version": 1,
				"metadata": {
					"tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.10.9"}],
					"component": {
						"type": "library",
						"bom-ref": "seeds-1@1.0.0",
						"name": "seeds",
						"version": "1.0.0",
						"properties": [
							{"name": "uv:package:is_project_root", "value": "true"}
						]
					}
				}
			}`,
			expected: true,
		},
		{
			name: "multiple components, one has is_project_root",
			sbom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.5",
				"version": 1,
				"metadata": {
					"tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.10.9"}],
					"component": {
						"type": "library",
						"bom-ref": "uv-workspace-4",
						"name": "uv-workspace",
						"properties": [
							{"name": "uv:package:is_synthetic_root", "value": "true"}
						]
					}
				},
				"components": [
					{
						"type": "library",
						"bom-ref": "albatross-1@0.1.0",
						"name": "albatross",
						"version": "0.1.0",
						"properties": [
							{"name": "uv:workspace:path", "value": "packages/albatross"}
						]
					},
					{
						"type": "library",
						"bom-ref": "seeds-2@1.0.0",
						"name": "seeds",
						"version": "1.0.0",
						"properties": [
							{"name": "uv:package:is_project_root", "value": "true"},
							{"name": "uv:workspace:path", "value": "packages/seeds"}
						]
					}
				]
			}`,
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom, err := parseAndValidateSBOM([]byte(tt.sbom))
			require.NoError(t, err)
			require.NotNil(t, sbom)

			result := hasProjectRoot(sbom)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestExtractWorkspacePackages(t *testing.T) {
	tests := []struct {
		name     string
		sbom     string
		expected []WorkspacePackage
	}{
		{
			name: "single workspace package",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "lib-core",
						"version": "0.1.0",
						"properties": [
							{"name": "uv:workspace:path", "value": "packages/lib-core"}
						]
					}
				]
			}`,
			expected: []WorkspacePackage{
				{Name: "lib-core", Version: "0.1.0", Path: "packages/lib-core"},
			},
		},
		{
			name: "multiple workspace packages",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "lib-core",
						"version": "0.1.0",
						"properties": [
							{"name": "uv:workspace:path", "value": "packages/lib-core"}
						]
					},
					{
						"name": "lib-utils",
						"version": "0.2.0",
						"properties": [
							{"name": "uv:workspace:path", "value": "packages/lib-utils"}
						]
					}
				]
			}`,
			expected: []WorkspacePackage{
				{Name: "lib-core", Version: "0.1.0", Path: "packages/lib-core"},
				{Name: "lib-utils", Version: "0.2.0", Path: "packages/lib-utils"},
			},
		},
		{
			name: "mixed workspace and regular packages",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "requests",
						"version": "2.31.0",
						"purl": "pkg:pypi/requests@2.31.0"
					},
					{
						"name": "lib-core",
						"version": "0.1.0",
						"properties": [
							{"name": "uv:workspace:path", "value": "packages/lib-core"}
						]
					},
					{
						"name": "pydantic",
						"version": "2.5.0",
						"purl": "pkg:pypi/pydantic@2.5.0"
					}
				]
			}`,
			expected: []WorkspacePackage{
				{Name: "lib-core", Version: "0.1.0", Path: "packages/lib-core"},
			},
		},
		{
			name: "component with other properties but not workspace path",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "colorama",
						"version": "0.4.6",
						"properties": [
							{"name": "uv:package:marker", "value": "sys_platform == 'win32'"}
						]
					}
				]
			}`,
			expected: nil,
		},
		{
			name: "component with multiple properties including workspace path",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "lib-core",
						"version": "0.1.0",
						"properties": [
							{"name": "some:other:property", "value": "some-value"},
							{"name": "uv:workspace:path", "value": "packages/lib-core"},
							{"name": "another:property", "value": "another-value"}
						]
					}
				]
			}`,
			expected: []WorkspacePackage{
				{Name: "lib-core", Version: "0.1.0", Path: "packages/lib-core"},
			},
		},
		{
			name: "no components",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": []
			}`,
			expected: nil,
		},
		{
			name: "sbom without components field",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				}
			}`,
			expected: nil,
		},
		{
			name: "component with empty properties array",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "some-package",
						"version": "1.0.0",
						"properties": []
					}
				]
			}`,
			expected: nil,
		},
		{
			name: "component with workspace path but empty value",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "lib-core",
						"version": "0.1.0",
						"properties": [
							{"name": "uv:workspace:path", "value": ""}
						]
					}
				]
			}`,
			expected: []WorkspacePackage{
				{Name: "lib-core", Version: "0.1.0", Path: ""},
			},
		},
		{
			name: "component with nil properties (missing field)",
			sbom: `{
				"metadata": {
					"component": {
						"name": "test-project",
						"version": "1.0.0"
					}
				},
				"components": [
					{
						"name": "some-package",
						"version": "1.0.0"
					}
				]
			}`,
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom, err := parseAndValidateSBOM([]byte(tt.sbom))
			require.NoError(t, err)
			require.NotNil(t, sbom)

			result := extractWorkspacePackages(sbom)
			assert.Equal(t, tt.expected, result)
		})
	}
}

package ecosystems

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewPluginOptionsFromRawFlags_AllFields(t *testing.T) {
	targetFile := "requirements.txt"
	maxTargets := 50

	tests := []struct {
		name     string
		rawFlags []string
		expected *SCAPluginOptions
		wantErr  bool
	}{
		{
			name: "all fields set",
			rawFlags: []string{
				"--file", targetFile,
				"--all-projects",
				"--dev",
				"--exclude", "foo",
				"--exclude-paths", "packages/api/package.json",
				"--no-build-isolation",
				"--fail-fast",
				"--strict-out-of-sync", "false",
				"--force-single-graph",
				"--internal-uv-workspace-packages",
				"--configuration-matching", "implementation.*",
				"--configuration-attributes", "buildtype:release,usage:java-runtime",
				"--gradle-sub-project", "myproject",
				"--all-sub-projects",
				"--init-script", "custom.gradle",
				"--gradle-skip-wrapper",
				"--include-provenance",
				"--include-component-metadata",
				"--bazel-target-query", "kind('go_binary', //...)",
				"--bazel-max-targets", "50",
				"--bazel-go",
				"--bazel-platforms", "//:linux_x86_64",
				"--detection-depth", "3",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:                    &targetFile,
					AllProjects:                   true,
					IncludeDev:                    true,
					Exclude:                       []string{"foo"},
					ExcludePaths:                  []string{"packages/api/package.json"},
					FailFast:                      true,
					AllowOutOfSync:                true,
					ForceSingleGraph:              true,
					ForceIncludeWorkspacePackages: true,
					IncludeProvenance:             true,
					IncludeComponentMetadata:      true,
					DetectionDepth:                3,
				},
				Python: PythonOptions{
					NoBuildIsolation: true,
				},
				Gradle: GradleOptions{
					ConfigurationMatching:   "implementation.*",
					ConfigurationAttributes: "buildtype:release,usage:java-runtime",
					SubProject:              "myproject",
					AllSubProjects:          true,
					InitScript:              "custom.gradle",
					SkipWrapper:             true,
				},
				Bazel: BazelOptions{
					TargetQuery: "kind('go_binary', //...)",
					MaxTargets:  &maxTargets,
					Go:          true,
					Platforms:   "//:linux_x86_64",
				},
			},
			wantErr: false,
		},
		{
			name:     "no arguments",
			rawFlags: []string{},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:  nil,
					AllProjects: false,
					IncludeDev:  false,
				},
				Python: PythonOptions{
					NoBuildIsolation: false,
				},
			},
			wantErr: false,
		},
		{
			name: "only target file",
			rawFlags: []string{
				"--file", targetFile,
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:  &targetFile,
					AllProjects: false,
					IncludeDev:  false,
				},
				Python: PythonOptions{
					NoBuildIsolation: false,
				},
			},
			wantErr: false,
		},
		{
			name: "only all-projects",
			rawFlags: []string{
				"--all-projects",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:  nil,
					AllProjects: true,
					IncludeDev:  false,
				},
				Python: PythonOptions{
					NoBuildIsolation: false,
				},
			},
			wantErr: false,
		},
		{
			name: "only dev",
			rawFlags: []string{
				"--dev",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:  nil,
					AllProjects: false,
					IncludeDev:  true,
				},
				Python: PythonOptions{
					NoBuildIsolation: false,
				},
			},
			wantErr: false,
		},
		{
			name: "-d is the Snyk debug flag, not dev",
			rawFlags: []string{
				"-d",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:  nil,
					AllProjects: false,
					IncludeDev:  false,
				},
				Python: PythonOptions{
					NoBuildIsolation: false,
				},
			},
			wantErr: false,
		},
		{
			name: "-d does not hide the flags around it",
			rawFlags: []string{
				"-d", "--all-projects", "--dev",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					AllProjects: true,
					IncludeDev:  true,
				},
				Python: PythonOptions{
					NoBuildIsolation: false,
				},
			},
			wantErr: false,
		},
		{
			name: "only exclude",
			rawFlags: []string{
				"--exclude", "foo,bar",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					Exclude: []string{"foo", "bar"},
				},
			},
			wantErr: false,
		},
		{
			name: "only exclude with single value",
			rawFlags: []string{
				"--exclude=Pipfile",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					Exclude: []string{"Pipfile"},
				},
			},
			wantErr: false,
		},
		{
			name: "exclude with multiple comma-separated values using equals syntax",
			rawFlags: []string{
				"--exclude=test1,test2,test3",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					Exclude: []string{"test1", "test2", "test3"},
				},
			},
			wantErr: false,
		},
		{
			name: "exclude-paths with multiple comma-separated values",
			rawFlags: []string{
				"--exclude-paths=packages/api/package.json,packages/web/package.json",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					ExcludePaths: []string{"packages/api/package.json", "packages/web/package.json"},
				},
			},
			wantErr: false,
		},
		{
			name: "only no-build-isolation",
			rawFlags: []string{
				"--no-build-isolation",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:  nil,
					AllProjects: false,
					IncludeDev:  false,
				},
				Python: PythonOptions{
					NoBuildIsolation: true,
				},
			},
			wantErr: false,
		},
		{
			name: "mixed boolean flags",
			rawFlags: []string{
				"--all-projects",
				"--no-build-isolation",
			},
			expected: &SCAPluginOptions{
				Global: GlobalOptions{
					TargetFile:  nil,
					AllProjects: true,
					IncludeDev:  false,
				},
				Python: PythonOptions{
					NoBuildIsolation: true,
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewPluginOptionsFromRawFlags(tt.rawFlags)

			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
			tt.expected.Global.RawFlags = tt.rawFlags
			tt.expected.Dotnet.CLIProjectIdentity = true
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestNewPluginOptionsFromRawFlags_FailFast(t *testing.T) {
	got, err := NewPluginOptionsFromRawFlags([]string{"--fail-fast"})

	assert.NoError(t, err)
	assert.True(t, got.Global.FailFast)
}

func TestNewPluginOptionsFromRawFlags_DetectionDepth(t *testing.T) {
	tests := []struct {
		name      string
		rawFlags  []string
		wantDepth int
		wantErr   bool
	}{
		{name: "space separated", rawFlags: []string{"--detection-depth", "2"}, wantDepth: 2},
		{name: "equals syntax", rawFlags: []string{"--detection-depth=4"}, wantDepth: 4},
		{name: "trims surrounding whitespace", rawFlags: []string{"--detection-depth= 4 "}, wantDepth: 4},
		// Unset must stay 0 so discovery keeps walking without a limit.
		{name: "absent leaves it unset", rawFlags: []string{"--all-projects"}, wantDepth: 0},
		{name: "empty value leaves it unset", rawFlags: []string{"--detection-depth="}, wantDepth: 0},
		// snyk/cli rejects each of these, so we do too.
		{name: "rejects zero", rawFlags: []string{"--detection-depth=0"}, wantErr: true},
		{name: "rejects a negative depth", rawFlags: []string{"--detection-depth=-2"}, wantErr: true},
		{name: "rejects a non-numeric value", rawFlags: []string{"--detection-depth=abc"}, wantErr: true},
		// Deliberate divergence: snyk/cli's Number() coercion accepts this.
		{name: "rejects a fractional depth", rawFlags: []string{"--detection-depth=3.5"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewPluginOptionsFromRawFlags(tt.rawFlags)

			if tt.wantErr {
				require.Error(t, err)
				assert.Nil(t, got)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantDepth, got.Global.DetectionDepth)
		})
	}
}

func TestParseDetectionDepth(t *testing.T) {
	depth, err := ParseDetectionDepth("2")
	require.NoError(t, err)
	assert.Equal(t, 2, depth)

	depth, err = ParseDetectionDepth("")
	require.NoError(t, err)
	assert.Zero(t, depth)

	_, err = ParseDetectionDepth("3.5")
	require.Error(t, err)
}

func TestWithDetectionDepth(t *testing.T) {
	assert.Equal(t, 5, NewPluginOptions().WithDetectionDepth(5).Global.DetectionDepth)
	assert.Zero(t, NewPluginOptions().Global.DetectionDepth)
}

func TestNewPluginOptionsFromRawFlags_ForceSingleGraph(t *testing.T) {
	got, err := NewPluginOptionsFromRawFlags([]string{"--force-single-graph"})

	assert.NoError(t, err)
	assert.True(t, got.Global.ForceSingleGraph)
}

func TestNewPluginOptionsFromRawFlags_ForceIncludeWorkspacePackages(t *testing.T) {
	got, err := NewPluginOptionsFromRawFlags([]string{"--internal-uv-workspace-packages"})

	assert.NoError(t, err)
	assert.True(t, got.Global.ForceIncludeWorkspacePackages)
}

func TestNewPluginOptionsFromRawFlags_StrictOutOfSync(t *testing.T) {
	tests := []struct {
		name                   string
		rawFlags               []string
		expectedAllowOutOfSync bool
	}{
		{
			name:                   "strict-out-of-sync=false sets AllowOutOfSync to true",
			rawFlags:               []string{"--strict-out-of-sync", "false"},
			expectedAllowOutOfSync: true,
		},
		{
			name:                   "strict-out-of-sync=true sets AllowOutOfSync to false",
			rawFlags:               []string{"--strict-out-of-sync", "true"},
			expectedAllowOutOfSync: false,
		},
		{
			name:                   "absent strict-out-of-sync defaults AllowOutOfSync to false",
			rawFlags:               []string{},
			expectedAllowOutOfSync: false,
		},
		{
			name:                   "invalid strict-out-of-sync defaults AllowOutOfSync to false",
			rawFlags:               []string{"--strict-out-of-sync", "invalid"},
			expectedAllowOutOfSync: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewPluginOptionsFromRawFlags(tt.rawFlags)

			assert.NoError(t, err)
			assert.Equal(t, tt.expectedAllowOutOfSync, got.Global.AllowOutOfSync)
		})
	}
}

func TestNewPluginOptionsFromRawFlags_SubProjectAlias(t *testing.T) {
	tests := []struct {
		name            string
		rawFlags        []string
		expectedProject string
	}{
		{
			name:            "--gradle-sub-project sets SubProject",
			rawFlags:        []string{"--gradle-sub-project", "app"},
			expectedProject: "app",
		},
		{
			name:            "--sub-project sets SubProject as legacy alias",
			rawFlags:        []string{"--sub-project", "app"},
			expectedProject: "app",
		},
		{
			name:            "--gradle-sub-project with equals syntax",
			rawFlags:        []string{"--gradle-sub-project=app"},
			expectedProject: "app",
		},
		{
			name:            "--sub-project with equals syntax",
			rawFlags:        []string{"--sub-project=app"},
			expectedProject: "app",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewPluginOptionsFromRawFlags(tt.rawFlags)
			assert.NoError(t, err)
			assert.Equal(t, tt.expectedProject, got.Gradle.SubProject)
		})
	}
}

func TestNewPluginOptionsFromRawFlags_UnknownFlags(t *testing.T) {
	rawFlags := []string{
		"--unknown-flag", "value",
		"--file", "package.json",
		"--dev",
		"--another-unknown",
	}

	got, err := NewPluginOptionsFromRawFlags(rawFlags)
	assert.NoError(t, err)
	assert.NotNil(t, got.Global.TargetFile)
	assert.Equal(t, "package.json", *got.Global.TargetFile)
	assert.True(t, got.Global.IncludeDev)
}

func TestNewPluginOptionsFromRawFlags_IncludeProvenance(t *testing.T) {
	got, err := NewPluginOptionsFromRawFlags([]string{"--include-provenance"})
	assert.NoError(t, err)
	assert.True(t, got.Global.IncludeProvenance)
}

func TestWithIncludeProvenance(t *testing.T) {
	options := NewPluginOptions().WithIncludeProvenance(true)
	assert.True(t, options.Global.IncludeProvenance)

	options = NewPluginOptions().WithIncludeProvenance(false)
	assert.False(t, options.Global.IncludeProvenance)
}

func TestNewPluginOptionsFromRawFlags_PackagesFolder(t *testing.T) {
	opts, err := NewPluginOptionsFromRawFlags([]string{"--packages-folder", "/src/Solution/packages"})
	assert.NoError(t, err)
	assert.Equal(t, "/src/Solution/packages", opts.Dotnet.PackagesFolder)
}

func TestWithPackagesFolder(t *testing.T) {
	opts := NewPluginOptions()
	assert.Empty(t, opts.Dotnet.PackagesFolder, "the .NET resolver derives the location when this is unset")

	assert.Equal(t, "/elsewhere", opts.WithPackagesFolder("/elsewhere").Dotnet.PackagesFolder)
}

func TestNewPluginOptionsFromRawFlags_DotnetTargetFramework(t *testing.T) {
	tests := []struct {
		name     string
		rawFlags []string
	}{
		{name: "space separated", rawFlags: []string{"--dotnet-target-framework", "net8.0"}},
		{name: "equals syntax", rawFlags: []string{"--dotnet-target-framework=net8.0"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, err := NewPluginOptionsFromRawFlags(tt.rawFlags)
			assert.NoError(t, err)
			assert.Equal(t, "net8.0", opts.Dotnet.TargetFramework)
		})
	}
}

func TestNewPluginOptionsFromRawFlags_DotnetTargetFrameworkDefault(t *testing.T) {
	opts, err := NewPluginOptionsFromRawFlags([]string{})
	assert.NoError(t, err)
	assert.Empty(t, opts.Dotnet.TargetFramework, "every declared target framework is reported when this is unset")
}

func TestWithDotnetTargetFramework(t *testing.T) {
	opts := NewPluginOptions()
	assert.Empty(t, opts.Dotnet.TargetFramework)
	assert.Equal(t, "net8.0", opts.WithDotnetTargetFramework("net8.0").Dotnet.TargetFramework)
}

func TestNewPluginOptionsFromRawFlags_AssetsProjectName(t *testing.T) {
	opts, err := NewPluginOptionsFromRawFlags([]string{"--assets-project-name"})
	assert.NoError(t, err)
	assert.True(t, opts.Dotnet.AssetsProjectName)

	opts, err = NewPluginOptionsFromRawFlags([]string{})
	assert.NoError(t, err)
	assert.False(t, opts.Dotnet.AssetsProjectName, "the directory-derived name is kept when this is unset")
}

func TestWithAssetsProjectName(t *testing.T) {
	opts := NewPluginOptions()
	assert.False(t, opts.Dotnet.AssetsProjectName)
	assert.True(t, opts.WithAssetsProjectName(true).Dotnet.AssetsProjectName)
	assert.False(t, opts.WithAssetsProjectName(false).Dotnet.AssetsProjectName)
}

// snyk-nuget-plugin concatenates --project-name-prefix as given. The value is
// not a path and is not trimmed, and it must not be confused with --project-name.
func TestNewPluginOptionsFromRawFlags_ProjectNamePrefix(t *testing.T) {
	const prefix = "pexip/mcu/dotnet/"

	tests := []struct {
		name     string
		rawFlags []string
	}{
		{name: "equals syntax", rawFlags: []string{"--project-name-prefix=" + prefix}},
		{name: "space separated", rawFlags: []string{"--project-name-prefix", prefix}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, err := NewPluginOptionsFromRawFlags(tt.rawFlags)
			assert.NoError(t, err)
			assert.Equal(t, prefix, opts.Dotnet.ProjectNamePrefix)
			assert.Nil(t, opts.Global.ProjectName, "--project-name is a different flag")
		})
	}

	t.Run("absent", func(t *testing.T) {
		opts, err := NewPluginOptionsFromRawFlags([]string{})
		assert.NoError(t, err)
		assert.Empty(t, opts.Dotnet.ProjectNamePrefix)
	})

	t.Run("not trimmed", func(t *testing.T) {
		opts, err := NewPluginOptionsFromRawFlags([]string{"--project-name-prefix= pexip/mcu/dotnet/ "})
		assert.NoError(t, err)
		assert.Equal(t, " pexip/mcu/dotnet/ ", opts.Dotnet.ProjectNamePrefix)
	})

	t.Run("does not steal --project-name", func(t *testing.T) {
		opts, err := NewPluginOptionsFromRawFlags([]string{"--project-name=libs", "--project-name-prefix=" + prefix})
		assert.NoError(t, err)
		assert.Equal(t, prefix, opts.Dotnet.ProjectNamePrefix)
		require.NotNil(t, opts.Global.ProjectName)
		assert.Equal(t, "libs", *opts.Global.ProjectName)

		opts, err = NewPluginOptionsFromRawFlags([]string{"--project-name=libs"})
		assert.NoError(t, err)
		assert.Empty(t, opts.Dotnet.ProjectNamePrefix, "naming a project does not invent a prefix")
		require.NotNil(t, opts.Global.ProjectName)
		assert.Equal(t, "libs", *opts.Global.ProjectName)
	})
}

func TestWithProjectNamePrefix(t *testing.T) {
	opts := NewPluginOptions()
	assert.Empty(t, opts.Dotnet.ProjectNamePrefix)

	assert.Equal(t, "pexip/mcu/dotnet/", opts.WithProjectNamePrefix("pexip/mcu/dotnet/").Dotnet.ProjectNamePrefix)
	assert.Equal(t, " pre ", opts.WithProjectNamePrefix(" pre ").Dotnet.ProjectNamePrefix)
	assert.Empty(t, opts.WithProjectNamePrefix("").Dotnet.ProjectNamePrefix)
}

func TestCLIProjectIdentity(t *testing.T) {
	assert.False(t, NewPluginOptions().Dotnet.CLIProjectIdentity,
		"SCM imports build their options this way and keep the SCM identity")

	opts, err := NewPluginOptionsFromRawFlags([]string{})
	assert.NoError(t, err)
	assert.True(t, opts.Dotnet.CLIProjectIdentity, "only the CLI has raw flags")

	assert.True(t, NewPluginOptions().WithCLIProjectIdentity(true).Dotnet.CLIProjectIdentity)
}

func TestNewPluginOptionsFromRawFlags_TargetFile(t *testing.T) {
	for _, rawFlags := range [][]string{
		{"test", "--file=obj/project.assets.json"},
		{"monitor", "--file", "obj/project.assets.json"},
	} {
		opts, err := NewPluginOptionsFromRawFlags(rawFlags)

		require.NoError(t, err)
		require.NotNil(t, opts.Global.TargetFile, rawFlags)
		assert.Equal(t, "obj/project.assets.json", *opts.Global.TargetFile, rawFlags)
	}
}

func TestWithIncludeComponentMetadata(t *testing.T) {
	assert.True(t, NewPluginOptions().WithIncludeComponentMetadata(true).Global.IncludeComponentMetadata)
	assert.False(t, NewPluginOptions().WithIncludeComponentMetadata(false).Global.IncludeComponentMetadata)
}

func TestNewPluginOptionsFromRawFlags_BuildToolArgs(t *testing.T) {
	tests := []struct {
		name     string
		rawFlags []string
		want     []string
	}{
		{name: "no double dash", rawFlags: []string{"--dev"}, want: nil},
		{
			name:     "tail after double dash",
			rawFlags: []string{"--dev", "--", "-Dscan.tag.snyk", "--no-configure-on-demand"},
			want:     []string{"-Dscan.tag.snyk", "--no-configure-on-demand"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewPluginOptionsFromRawFlags(tt.rawFlags)

			require.NoError(t, err)
			assert.True(t, got.Global.IncludeDev)
			assert.Equal(t, tt.want, got.Global.BuildToolArgs)
		})
	}
}

func TestNewPluginOptionsFromRawFlags_SnykFlagAfterDoubleDashNotParsed(t *testing.T) {
	got, err := NewPluginOptionsFromRawFlags([]string{"--", "--init-script", "x.gradle"})

	require.NoError(t, err)
	assert.Empty(t, got.Gradle.InitScript)
	assert.Equal(t, []string{"--init-script", "x.gradle"}, got.Global.BuildToolArgs)
}

func TestWithBuildToolArgs(t *testing.T) {
	args := []string{"-q"}
	opts := NewPluginOptions().WithBuildToolArgs(args)
	args[0] = "mutated"

	assert.Equal(t, []string{"-q"}, opts.Global.BuildToolArgs)
}

func TestNewPluginOptionsFromRawFlags_ValueFlagBeforeDoubleDash(t *testing.T) {
	_, err := NewPluginOptionsFromRawFlags([]string{"--file", "--", "-q"})

	require.ErrorContains(t, err, "--file requires a value")
}

func TestNewPluginOptionsFromRawFlags_TrailingDoubleDash(t *testing.T) {
	got, err := NewPluginOptionsFromRawFlags([]string{"--dev", "--"})

	require.NoError(t, err)
	assert.Nil(t, got.Global.BuildToolArgs, "must match WithBuildToolArgs, which buildPluginOptions uses")
}

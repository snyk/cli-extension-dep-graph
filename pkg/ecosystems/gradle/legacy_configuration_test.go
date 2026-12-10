package gradle

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/scatest"
)

func TestApplyLegacyConfigurationArg(t *testing.T) {
	tests := []struct {
		name         string
		matching     string
		args         []string
		wantMatching string
		wantArgs     []string
	}{
		{name: "no args", wantArgs: nil},
		{name: "no --configuration", args: []string{"-q"}, wantArgs: []string{"-q"}},
		{
			name: "separate value", args: []string{"-q", "--configuration", "runtimeClasspath", "--offline"},
			wantMatching: "^runtimeClasspath$", wantArgs: []string{"-q", "--offline"},
		},
		{
			name: "equals value", args: []string{"--configuration=compileClasspath", "-q"},
			wantMatching: "^compileClasspath$", wantArgs: []string{"-q"},
		},
		{
			name: "overrides --configuration-matching, as legacy does", matching: "test.*",
			args: []string{"--configuration", "runtimeClasspath"}, wantMatching: "^runtimeClasspath$", wantArgs: []string{},
		},
		{
			name: "last occurrence wins", args: []string{"--configuration=a", "--configuration", "b"},
			wantMatching: "^b$", wantArgs: []string{},
		},
		{
			name: "value is a regex, unescaped, as legacy does", args: []string{"--configuration", "a|b"},
			wantMatching: "^a|b$", wantArgs: []string{},
		},
		{
			name: "other flags with the prefix are forwarded", args: []string{"--configuration-cache"},
			wantArgs: []string{"--configuration-cache"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := ecosystems.NewPluginOptions().WithGradleConfigurationMatching(tt.matching).WithBuildToolArgs(tt.args)
			original := append([]string(nil), options.Global.BuildToolArgs...)

			got, err := applyLegacyConfigurationArg(options)

			require.NoError(t, err)
			assert.Equal(t, tt.wantMatching, got.Gradle.ConfigurationMatching)
			assert.Equal(t, tt.wantArgs, got.Global.BuildToolArgs)
			assert.Equal(t, original, options.Global.BuildToolArgs, "caller's options must not change")
			assert.Equal(t, tt.matching, options.Gradle.ConfigurationMatching, "caller's options must not change")
		})
	}
}

func TestApplyLegacyConfigurationArg_Invalid(t *testing.T) {
	for name, args := range map[string][]string{
		"missing value":         {"-q", "--configuration"},
		"flag instead of name":  {"--configuration", "--offline"},
		"empty equals value":    {"--configuration="},
		"empty separate value":  {"--configuration", ""},
		"invalid regex":         {"--configuration", "("},
		"empty earlier value":   {"--configuration=", "--configuration", "b"},
		"invalid earlier regex": {"--configuration", "(", "--configuration=b"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := applyLegacyConfigurationArg(ecosystems.NewPluginOptions().WithBuildToolArgs(args))

			var catalogErr snyk_errors.Error
			require.ErrorAs(t, err, &catalogErr)
			assert.Equal(t, "SNYK-CLI-0004", catalogErr.ErrorCode)
			assert.Contains(t, catalogErr.Detail, "--configuration ")
			assert.NotContains(t, catalogErr.Detail, "--configuration-matching")
		})
	}
}

// Fails before discovery, so it needs no Gradle.
func TestBuildDepGraphsFromDir_AppliesLegacyConfigurationArg(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "build.gradle"), nil, 0o600))

	results, err := scatest.Run(context.Background(), NewGradlePlugin(), logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithBuildToolArgs([]string{"--configuration", "--offline"}))

	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Contains(t, catalogErr.Detail, "--configuration ")
	assert.Empty(t, results)
}

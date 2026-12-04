package gradle

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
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
			name: "missing value is forwarded untouched", matching: "test.*", args: []string{"-q", "--configuration"},
			wantMatching: "test.*", wantArgs: []string{"-q", "--configuration"},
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

			got := applyLegacyConfigurationArg(options)

			assert.Equal(t, tt.wantMatching, got.Gradle.ConfigurationMatching)
			assert.Equal(t, tt.wantArgs, got.Global.BuildToolArgs)
			assert.Equal(t, original, options.Global.BuildToolArgs, "caller's options must not change")
			assert.Equal(t, tt.matching, options.Gradle.ConfigurationMatching, "caller's options must not change")
		})
	}
}

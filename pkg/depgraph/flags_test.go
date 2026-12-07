package depgraph

import (
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/legacycli"
	"github.com/snyk/cli-extension-dep-graph/v2/internal/workflow"
)

// The opt-out only works if the flag reaches the legacy CLI argv, so parse it
// with the workflow's own flag set and check what PrepareLegacyFlags builds.
func TestSwiftCleanupBuildDirFlag_ReachesLegacyCLI(t *testing.T) {
	testCases := []struct {
		name     string
		args     []string
		expected []string
	}{
		{name: "not provided - not forwarded", args: []string{}, expected: nil},
		{name: "without value - not forwarded", args: []string{"--swift-cleanup-build-dir"}, expected: nil},
		{name: "explicit true - not forwarded", args: []string{"--swift-cleanup-build-dir=true"}, expected: nil},
		{
			name:     "explicit false - forwarded",
			args:     []string{"--swift-cleanup-build-dir=false"},
			expected: []string{"--swift-cleanup-build-dir=false"},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			flagSet := getFlagSet()
			require.NoError(t, flagSet.Parse(tt.args))
			cfg := configuration.New()
			require.NoError(t, cfg.AddFlagSet(flagSet))

			nopLogger := zerolog.Nop()
			legacycli.PrepareLegacyFlags("--print-graph", cfg, &nopLogger)

			var forwarded []string
			for _, arg := range cfg.GetStringSlice(configuration.RAW_CMD_ARGS) {
				if strings.HasPrefix(arg, "--"+workflow.FlagSwiftCleanupBuildDir) {
					forwarded = append(forwarded, arg)
				}
			}
			assert.Equal(t, tt.expected, forwarded)
		})
	}
}

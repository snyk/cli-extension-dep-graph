package depgraph

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/workflow"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/configkeys"
)

// Callers set these keys by importing configkeys, so each one must be a flag
// the workflow registers, or the key the workflow reads.
func TestConfigKeys_AreTheKeysTheWorkflowReads(t *testing.T) {
	flags := getFlagSet()

	for _, key := range []string{
		configkeys.FailFast,
		configkeys.PrintOutputJSONLWithErrors,
		configkeys.EffectiveGraph,
		configkeys.EffectiveGraphWithErrors,
		configkeys.DotnetRuntimeResolution,
		configkeys.IncludeComponentMetadata,
		configkeys.UseSBOMResolution,
		configkeys.ForceSingleGraph,
	} {
		assert.NotNil(t, flags.Lookup(key), "%s is not a registered depgraph flag", key)
	}

	assert.Equal(t, workflow.ConfigKeyKeepCallerGraphMode, configkeys.KeepCallerGraphMode)
	assert.Equal(t, configkeys.KeepCallerGraphMode, ConfigKeyKeepCallerGraphMode)
}

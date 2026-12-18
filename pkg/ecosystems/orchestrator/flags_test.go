package orchestrator

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// GetAllFlags is what downstream consumers read to register these feature
// flags with the flag service. A resolver missing from it is never gated per
// org — its config key simply stays false everywhere — so every flag the
// registry checks must appear here, except uv: see TestGetAllFlags_DoesNotExposeUv.
func TestGetAllFlags_ExposesEveryRegisteredFlag(t *testing.T) {
	flags := GetAllFlags()

	for _, f := range allFlags {
		assert.Equal(t, f.Value, flags[f.Key], "flag %q should be exposed for org-level registration", f.Key)
	}

	assert.Len(t, flags, len(allFlags), "no flag should be dropped by key collision")
	assert.Contains(t, flags, FlagDotnetResolver.Key)
	assert.Contains(t, flags, FlagPythonResolver.Key)
}

// os-flows already registers the uv key with its remote flag name. A consumer
// that copies GetAllFlags would overwrite that registration, so uv is
// deliberately absent.
func TestGetAllFlags_DoesNotExposeUv(t *testing.T) {
	assert.NotContains(t, GetAllFlags(), FlagUvResolver.Key)
}

package gradle

import (
	"strings"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
)

const legacyConfigurationFlag = "--configuration"

// applyLegacyConfigurationArg turns a legacy --configuration X after "--" into
// ConfigurationMatching ^X$ and drops it from the forwarded arguments. As in
// snyk-gradle-plugin, it overrides --configuration-matching. The caller's
// options are left unchanged.
func applyLegacyConfigurationArg(options *ecosystems.SCAPluginOptions) *ecosystems.SCAPluginOptions {
	args := options.Global.BuildToolArgs
	var (
		forwarded []string
		value     string
		found     bool
	)
	for i := 0; i < len(args); i++ {
		switch {
		case strings.HasPrefix(args[i], legacyConfigurationFlag+"="):
			value, found = strings.TrimPrefix(args[i], legacyConfigurationFlag+"="), true
		case args[i] == legacyConfigurationFlag && i+1 < len(args):
			i++
			value, found = args[i], true
		default:
			forwarded = append(forwarded, args[i])
		}
	}
	if !found {
		return options
	}

	result := *options
	result.Global.BuildToolArgs = append([]string{}, forwarded...)
	result.Gradle.ConfigurationMatching = "^" + value + "$"
	return &result
}

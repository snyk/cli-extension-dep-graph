package gradle

import (
	"fmt"
	"regexp"
	"strings"

	clierrors "github.com/snyk/error-catalog-golang-public/cli"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
)

const legacyConfigurationFlag = "--configuration"

// applyLegacyConfigurationArg turns a legacy --configuration X after "--" into
// ConfigurationMatching ^X$ and drops it from the forwarded arguments. As in
// snyk-gradle-plugin, X is an unescaped regex and it overrides
// --configuration-matching. The caller's options are left unchanged.
func applyLegacyConfigurationArg(options *ecosystems.SCAPluginOptions) (*ecosystems.SCAPluginOptions, error) {
	args := options.Global.BuildToolArgs
	var (
		forwarded []string
		pattern   string
		found     bool
	)
	for i := 0; i < len(args); i++ {
		var value string
		switch {
		case strings.HasPrefix(args[i], legacyConfigurationFlag+"="):
			value = strings.TrimPrefix(args[i], legacyConfigurationFlag+"=")
		case args[i] == legacyConfigurationFlag:
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return nil, invalidLegacyConfigurationError("needs a configuration name")
			}
			i++
			value = args[i]
		default:
			forwarded = append(forwarded, args[i])
			continue
		}

		var err error
		if pattern, err = legacyConfigurationPattern(value); err != nil {
			return nil, err
		}
		found = true
	}
	if !found {
		return options, nil
	}

	result := *options
	result.Global.BuildToolArgs = append([]string{}, forwarded...)
	result.Gradle.ConfigurationMatching = pattern
	return &result, nil
}

func legacyConfigurationPattern(value string) (string, error) {
	if value == "" {
		return "", invalidLegacyConfigurationError("needs a configuration name")
	}
	pattern := "^" + value + "$"
	if _, err := regexp.Compile(pattern); err != nil {
		return "", invalidLegacyConfigurationError(fmt.Sprintf("value %q is not a valid regex: %v", value, err))
	}
	return pattern, nil
}

func invalidLegacyConfigurationError(reason string) error {
	return clierrors.NewInvalidFlagOptionError(fmt.Sprintf("%s after -- %s.", legacyConfigurationFlag, reason))
}

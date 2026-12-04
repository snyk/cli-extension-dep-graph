package gradle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
)

// ErrUnsupportedBuildToolArg is returned for an argument after "--" that would
// change what Gradle scans or break the resolver's output parsing.
var ErrUnsupportedBuildToolArg = errors.New("unsupported Gradle argument after --")

// ValidateOptions validates the provided options and returns an error if any are invalid.
// This should be called early in the process to fail fast on configuration errors.
// The dir parameter is used to resolve and validate relative init script paths.
func ValidateOptions(dir string, options *ecosystems.SCAPluginOptions) error {
	if options == nil {
		return nil // No options to validate
	}

	// Validate Gradle configuration matching regex if provided
	if options.Gradle.ConfigurationMatching != "" {
		if _, err := regexp.Compile(options.Gradle.ConfigurationMatching); err != nil {
			return fmt.Errorf("invalid --configuration-matching regex pattern '%s': %w", options.Gradle.ConfigurationMatching, err)
		}
	}

	// Validate Gradle configuration attributes if provided
	if options.Gradle.ConfigurationAttributes != "" {
		if err := validateConfigurationAttributes(options.Gradle.ConfigurationAttributes); err != nil {
			return err
		}
	}

	// Validate user init script if provided
	if userInitScript := options.Gradle.InitScript; userInitScript != "" {
		if err := validateInitScript(dir, userInitScript); err != nil {
			return err
		}
	}

	if err := validateBuildToolArgs(options.Global.BuildToolArgs); err != nil {
		return err
	}

	// Add validation for other options as needed in the future

	return nil
}

var (
	// Short flags that take a value also match attached forms such as -psub.
	deniedShortValueFlags = []string{"-p", "-b", "-c"}
	deniedShortFlags      = []string{"-m"}
	deniedLongFlags       = []string{"--project-dir", "--build-file", "--settings-file", "--console", "--dry-run"}
)

func validateBuildToolArgs(args []string) error {
	for _, arg := range args {
		if isDeniedBuildToolArg(arg) {
			return fmt.Errorf("%w: %s", ErrUnsupportedBuildToolArg, arg)
		}
	}
	return nil
}

func isDeniedBuildToolArg(arg string) bool {
	for _, flag := range deniedLongFlags {
		if arg == flag || strings.HasPrefix(arg, flag+"=") {
			return true
		}
	}
	for _, flag := range deniedShortValueFlags {
		if strings.HasPrefix(arg, flag) {
			return true
		}
	}
	for _, flag := range deniedShortFlags {
		if arg == flag {
			return true
		}
	}
	return false
}

// validateInitScript validates an init script path (absolute or relative).
func validateInitScript(projectDir, initPath string) error {
	// Basic sanity checks
	if strings.TrimSpace(initPath) == "" {
		return fmt.Errorf("user init script path is empty")
	}

	// Resolve to absolute path for validation
	resolvedPath := initPath
	if !filepath.IsAbs(initPath) {
		resolvedPath = filepath.Join(projectDir, initPath)
	}

	// Validate that the file exists and is not a directory
	info, err := os.Stat(resolvedPath)
	if err != nil {
		return fmt.Errorf("user init script not found: %s: %w", initPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("user init script is a directory, not a file: %s", initPath)
	}

	return nil
}

// validateConfigurationAttributes validates the configuration-attributes flag format.
// Expected format: "key1:value1,key2:value2" where keys and values are non-empty.
func validateConfigurationAttributes(attributes string) error {
	// Basic sanity check
	if strings.TrimSpace(attributes) == "" {
		return fmt.Errorf("--configuration-attributes cannot be empty")
	}

	// Split on commas to get individual key:value pairs
	pairs := strings.Split(attributes, ",")
	if len(pairs) == 0 {
		return fmt.Errorf("--configuration-attributes must contain at least one key:value pair")
	}

	for i, pair := range pairs {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			return fmt.Errorf("--configuration-attributes entry %d is empty", i+1)
		}

		// Verify that each pair is in 'key:value' format
		// Allows colon in values, e.g. "buildtype:release:debug"
		key, value, found := strings.Cut(pair, ":")
		if !found {
			return fmt.Errorf("--configuration-attributes entry '%s' must be in 'key:value' format", pair)
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		if key == "" {
			return fmt.Errorf("--configuration-attributes entry '%s' has empty key", pair)
		}
		if value == "" {
			return fmt.Errorf("--configuration-attributes entry '%s' has empty value", pair)
		}
	}

	return nil
}

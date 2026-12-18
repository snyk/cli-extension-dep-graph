package orchestrator

type flag struct {
	Key   string
	Value string
}

var FlagUnifiedTestAPIOsCLI = flag{
	Key:   "internal_snyk_cli_use_unified_test_api_for_os_cli_test",
	Value: "unified-test-api-os-cli-v2",
}

var FlagNewGradleResolver = flag{
	Key:   "internal_new_gradle_resolver",
	Value: "internal-new-gradle-resolver",
}

var FlagBazelResolver = flag{
	Key:   "internal-bazel-resolver",
	Value: "internal-bazel-resolver",
}

var FlagBunResolver = flag{
	Key:   "internal-bun-resolver",
	Value: "internal-bun-resolver",
}

var FlagCargoResolver = flag{
	Key:   "internal-cargo-resolver",
	Value: "internal-cargo-resolver",
}

var FlagPnpmResolver = flag{
	Key:   "internal-pnpm-resolver",
	Value: "internal-pnpm-resolver",
}

var FlagDotnetResolver = flag{
	Key:   "internal-dotnet-resolver",
	Value: "internal-dotnet-resolver",
}

var FlagPythonResolver = flag{
	Key:   "internal-python-resolver",
	Value: "internal-python-resolver",
}

// FlagUvResolver gates uv in the default registry. It is left out of allFlags
// on purpose: see TestGetAllFlags_DoesNotExposeUv.
var FlagUvResolver = flag{
	Key:   "internal_snyk_cli_uv_enabled",
	Value: "enableUvCLI",
}

var allFlags = []flag{
	FlagUnifiedTestAPIOsCLI,
	FlagNewGradleResolver,
	FlagBazelResolver,
	FlagBunResolver,
	FlagCargoResolver,
	FlagPnpmResolver,
	FlagDotnetResolver,
	FlagPythonResolver,
}

// GetAllFlags returns all feature flags as a map of key to flag name.
func GetAllFlags() map[string]string {
	result := make(map[string]string, len(allFlags))
	for _, f := range allFlags {
		result[f.Key] = f.Value
	}
	return result
}

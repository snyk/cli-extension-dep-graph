// Package configkeys holds the configuration keys other modules set when they
// invoke the depgraph workflow, so a caller can import them instead of
// copying the strings. A key renamed here then breaks the caller's build
// rather than silently changing what the workflow does for it.
//
// It imports nothing, so depending on it compiles nothing else from this
// module. cli-extension-sbom is the caller today.
package configkeys

const (
	// FailFast stops at the first project that fails to resolve.
	FailFast = "fail-fast"
	// PrintOutputJSONLWithErrors prints JSONL output that includes errors.
	PrintOutputJSONLWithErrors = "print-output-jsonl-with-errors"
	// EffectiveGraph returns the pruned dependency graph.
	EffectiveGraph = "effective-graph"
	// EffectiveGraphWithErrors returns the pruned dependency graph with errors.
	EffectiveGraphWithErrors = "effective-graph-with-errors"
	// DotnetRuntimeResolution enables .NET runtime resolution scanning.
	DotnetRuntimeResolution = "dotnet-runtime-resolution"
	// IncludeComponentMetadata adds component metadata (hashes, distribution
	// URLs) as node labels.
	IncludeComponentMetadata = "include-component-metadata"
	// UseSBOMResolution uses SBOM resolution instead of the legacy CLI.
	UseSBOMResolution = "use-sbom-resolution"
	// ForceSingleGraph prevents splitting the graph within an ecosystem.
	ForceSingleGraph = "force-single-graph"

	// KeepCallerGraphMode is a configuration key, not a CLI flag. A caller sets
	// it to have SBOM resolution hand its graph flags to the legacy CLI
	// unchanged instead of forcing the effective graph with errors.
	// cli-extension-sbom sets it so `snyk sbom` gets the same legacy graphs as
	// the standard depgraph path; `snyk test` (cli-extension-os-flows) does not.
	KeepCallerGraphMode = "internal-keep-caller-graph-mode"
)

// Package configkeys holds the configuration keys other modules set when they
// invoke the depgraph workflow, so a renamed key breaks the caller's build.
package configkeys

const (
	FailFast                   = "fail-fast"
	PrintOutputJSONLWithErrors = "print-output-jsonl-with-errors"
	EffectiveGraph             = "effective-graph"
	EffectiveGraphWithErrors   = "effective-graph-with-errors"
	DotnetRuntimeResolution    = "dotnet-runtime-resolution"
	IncludeComponentMetadata   = "include-component-metadata"
	UseSBOMResolution          = "use-sbom-resolution"
	ForceSingleGraph           = "force-single-graph"

	// KeepCallerGraphMode is a configuration key, not a CLI flag. When set,
	// SBOM resolution passes the caller's graph flags to the legacy CLI
	// instead of forcing the effective graph with errors.
	KeepCallerGraphMode = "internal-keep-caller-graph-mode"
)

package legacy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/snyk/dep-graph/go/pkg/depgraph"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/configuration"
	gafworkflow "github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/legacycli"
	"github.com/snyk/cli-extension-dep-graph/v2/internal/workflow"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/depgraph/parsers"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
)

const PluginName = "legacycli"

// GraphMode selects which dep-graph output the plugin asks the legacy CLI for.
// `snyk sbom` uses GraphModeCaller, as its output is the raw graph unless -p is set;
// `snyk test` uses the default for the pruned graph plus per-project error lines.
type GraphMode int

const (
	// GraphModeEffectiveWithErrors (default) asks for --print-effective-graph-with-errors,
	// or --print-graph when print-output-jsonl-with-errors is set. The legacy CLI
	// prunes these graphs; native graphs are pruned to match (EffectiveGraphRequested).
	GraphModeEffectiveWithErrors GraphMode = iota
	// GraphModeCaller passes the caller's graph flags through unchanged.
	GraphModeCaller
)

// EffectiveGraphRequested reports whether the legacy CLI, invoked in mode with
// cfg, returns an effective graph: one it prunes above the path threshold or
// with -p. It mirrors buildLegacyConfig and ChooseGraphArgument, and the
// legacy CLI skipping pruning under --print-output-jsonl-with-errors, so
// native graphs can be returned in the same graph mode.
func EffectiveGraphRequested(cfg configuration.Configuration, mode GraphMode) bool {
	if cfg.GetBool(workflow.FlagPrintOutputJsonlWithErrors) {
		return false
	}
	if mode == GraphModeEffectiveWithErrors {
		return true
	}
	return cfg.GetBool(workflow.FlagPrintEffectiveGraph) || cfg.GetBool(workflow.FlagPrintEffectiveGraphWithErrors)
}

type Resolver struct {
	ictx      gafworkflow.InvocationContext
	graphMode GraphMode
}

// Option configures a Resolver.
type Option func(*Resolver)

// WithGraphMode sets the graph the plugin asks the legacy CLI for.
func WithGraphMode(mode GraphMode) Option {
	return func(r *Resolver) {
		r.graphMode = mode
	}
}

func NewPlugin(ictx gafworkflow.InvocationContext, opts ...Option) *Resolver {
	r := &Resolver{ictx: ictx}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

func (l *Resolver) GetName() string {
	return PluginName
}

// DetectionGlobs implements ecosystems.SCAPlugin. Nil: the legacy CLI detects every
// ecosystem itself.
func (l *Resolver) DetectionGlobs() []string {
	return nil
}

// InputGlobs implements ecosystems.SCAPlugin. The legacy CLI handles every
// ecosystem, so it may read any file.
func (l *Resolver) InputGlobs() []string {
	return []string{ecosystems.AllFilesGlob}
}

var _ ecosystems.SCAPlugin = (*Resolver)(nil)

// BuildDepGraphsFromDir invokes the legacy CLI workflow and emits one
// SCAResult per dep-graph via onGraph. Empty results from the legacy
// CLI (exit code 3, or successful invocation producing no graphs)
// return nil with no callback invocations; callers decide what to do
// based on totals across all plugins.
func (l *Resolver) BuildDepGraphsFromDir(
	ctx context.Context,
	log logger.Logger,
	_ string,
	opts *ecosystems.SCAPluginOptions,
	onGraph ecosystems.OnGraphFunc,
) error {
	if opts == nil {
		return fmt.Errorf("cannot resolve dependencies without options")
	}

	legacyConfig := buildLegacyConfig(l.ictx.GetConfiguration(), opts, l.graphMode)

	depGraphs, err := legacycli.InvokeLegacy(l.ictx, legacyConfig, l.ictx.GetEnhancedLogger())
	if err != nil {
		if errors.Is(err, legacycli.ErrNoDepGraphsFound) || legacycli.IsNoProjectFoundError(err) {
			log.Debug(ctx, "No projects found in legacy CLI call")
			return nil
		}
		return fmt.Errorf("error handling legacy workflow: %w", err)
	}

	for i := range depGraphs {
		result := depGraphOutputToSCAResult(ctx, log, &depGraphs[i])
		if result.ResolverMetadata != nil && result.ResolverMetadata.NormalisedTargetFile != "" {
			result.ProcessedFiles = []string{result.ResolverMetadata.NormalisedTargetFile}
		}
		if err := onGraph(result); err != nil {
			return err
		}
	}

	return nil
}

// buildLegacyConfig clones the live config and applies legacy-CLI-specific transformations.
//
// `opts.Global.ExcludePaths` is the canonical channel by which the orchestrators tell us "skip these files" —
// it carries the user's `--exclude-paths` (parsed onto opts at construction) plus any files earlier plugins
// reported as processed. When non-empty, we write it onto the cloned config's FlagExcludePaths, overriding
// whatever was already there: in every production path the user's `--exclude-paths` is also on opts, so the
// live config's value is a subset of opts and the override is lossless.
//
// In GraphModeCaller the graph flags are left as the caller set them.
func buildLegacyConfig(src configuration.Configuration, opts *ecosystems.SCAPluginOptions, mode GraphMode) configuration.Configuration {
	cfg := src.Clone()

	if mode == GraphModeEffectiveWithErrors {
		cfg.Unset(workflow.FlagPrintEffectiveGraph)

		if cfg.GetBool(workflow.FlagPrintOutputJsonlWithErrors) {
			cfg.Set(workflow.FlagPrintEffectiveGraphWithErrors, false)
		} else {
			cfg.Set(workflow.FlagPrintEffectiveGraphWithErrors, true)
		}
	}

	if len(opts.Global.ExcludePaths) > 0 {
		cfg.Set(workflow.FlagExcludePaths, strings.Join(opts.Global.ExcludePaths, ","))
	}

	return cfg
}

// depGraphOutputToSCAResult converts a parsed legacy CLI output line to an SCAResult.
// Per-result errors are placed on result.Error; a partial dep graph alongside an error
// is preserved. The legacy CLI's `normalisedTargetFile` is forwarded onto
// ResolverMetadata.NormalisedTargetFile (the canonical manifest path); its
// `targetFileFromPlugin` is forwarded onto Identity.TargetFile (the plugin-reported name).
func depGraphOutputToSCAResult(ctx context.Context, log logger.Logger, output *parsers.DepGraphOutput) ecosystems.SCAResult {
	result := ecosystems.SCAResult{
		ProjectDescriptor: identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				TargetFile:    output.TargetFileFromPlugin,
				TargetRuntime: output.TargetRuntime,
			},
		},
		ResolverMetadata: &ecosystems.ResolverMetadata{
			PluginName:           PluginName,
			NormalisedTargetFile: output.NormalisedTargetFile,
		},
	}

	// If there's an error in the output, parse as ErrorCatalog so os-flows can render it
	// (expected with --print-effective-graph-with-errors). Use the first error when the
	// JSON API provides multiple.
	if len(output.Error) > 0 {
		if errs, err := snyk_errors.FromJSONAPIErrorBytes(output.Error); err == nil && len(errs) > 0 {
			result.Error = errs[0]
		} else {
			result.Error = errors.New(string(output.Error))
		}
	}

	// Parse the depgraph JSON if present (may be partial even with errors).
	if len(output.DepGraph) > 0 {
		var dg depgraph.DepGraph
		if err := json.Unmarshal(output.DepGraph, &dg); err != nil {
			// JSON parsing failed — this is a real error, not an expected CLI error.
			log.Error(
				ctx,
				"Failed to unmarshal depgraph JSON",
				logger.Attr("err", err),
				logger.Attr("targetFile", output.NormalisedTargetFile),
			)
			// Preserve any per-result CLI error already captured from output.Error; the
			// upstream error is likely more user-meaningful than our parse failure.
			if result.Error == nil {
				result.Error = fmt.Errorf("failed to unmarshal depgraph: %w", err)
			}
			return result
		}

		result.DepGraph = &dg
		result.ProjectDescriptor.Identity.ProjectType = dg.PkgManager.Name

		if rootPkg := dg.GetRootPkg(); rootPkg != nil {
			result.ProjectDescriptor.Identity.RootComponentName = rootPkg.Info.Name
		}
	}

	return result
}

package orchestrator

import (
	"context"
	"fmt"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
)

type nativePlugin struct {
	plugins        []ecosystems.SCAPlugin
	effectiveGraph bool
}

var _ ecosystems.SCAPlugin = (*nativePlugin)(nil)

// NativePluginOption configures the plugin NativePlugin returns.
type NativePluginOption func(*nativePlugin)

// WithEffectiveGraph returns each graph as an effective graph, pruned as the
// legacy CLI prunes for --print-effective-graph. Callers set it when they ask
// the legacy fallback for an effective graph too, so both agree.
func WithEffectiveGraph(enabled bool) NativePluginOption {
	return func(p *nativePlugin) {
		p.effectiveGraph = enabled
	}
}

// NativePlugin lets callers place another resolver before the legacy fallback
// while retaining the registry's feature gates and dependency order. Graphs
// are returned as resolved unless WithEffectiveGraph is set.
func (r *PluginRegistry) NativePlugin(opts ...NativePluginOption) ecosystems.SCAPlugin {
	p := &nativePlugin{plugins: r.plugins}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (*nativePlugin) GetName() string          { return "native" }
func (*nativePlugin) DetectionGlobs() []string { return nil }
func (*nativePlugin) InputGlobs() []string     { return []string{ecosystems.AllFilesGlob} }

func (p *nativePlugin) BuildDepGraphsFromDir(
	ctx context.Context,
	log logger.Logger,
	dir string,
	opts *ecosystems.SCAPluginOptions,
	onGraph ecosystems.OnGraphFunc,
) error {
	localOpts := *opts
	localOpts.Global.ExcludePaths = append(ecosystems.CommaSeparatedString(nil), opts.Global.ExcludePaths...)

	for _, plugin := range p.plugins {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("native resolution canceled: %w", err)
		}
		emitted := false
		hadError := false
		var callbackErr error
		var processedFiles []string
		seen := make(map[string]struct{})
		emit := func(result ecosystems.SCAResult) error {
			if callbackErr != nil {
				return callbackErr
			}
			emitted = true
			if p.effectiveGraph {
				toEffectiveGraph(&result, &localOpts)
			}
			hadError = hadError || result.Error != nil
			for _, file := range result.ProcessedFiles {
				if _, exists := seen[file]; !exists {
					seen[file] = struct{}{}
					processedFiles = append(processedFiles, file)
				}
			}
			ensureNativeResultMetadata(&result, plugin.GetName(), &localOpts)
			callbackErr = onGraph(result)
			return callbackErr
		}
		log.Info(ctx, fmt.Sprintf("Executing %s plugin", plugin.GetName()))
		err := plugin.BuildDepGraphsFromDir(ctx, log, dir, &localOpts, emit)
		if callbackErr != nil {
			return fmt.Errorf("streaming native result: %w", callbackErr)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("running %s plugin: %w", plugin.GetName(), ctxErr)
		}
		if err != nil {
			return fmt.Errorf("running %s plugin: %w", plugin.GetName(), err)
		}
		localOpts.WithExcludePaths(processedFiles)
		if emitted && (!localOpts.Global.AllProjects || (localOpts.Global.FailFast && hadError)) {
			break
		}
	}
	return nil
}

// Native resolver errors can omit metadata that the SBOM flow needs to report them.
func ensureNativeResultMetadata(result *ecosystems.SCAResult, pluginName string, opts *ecosystems.SCAPluginOptions) {
	if result.ResolverMetadata != nil {
		return
	}
	target := result.ProjectDescriptor.GetTargetFile()
	if target == "" && opts.Global.TargetFile != nil {
		target = *opts.Global.TargetFile
	}
	if target == "" {
		target = pluginName
	}
	result.ResolverMetadata = &ecosystems.ResolverMetadata{PluginName: pluginName, NormalisedTargetFile: target}
}

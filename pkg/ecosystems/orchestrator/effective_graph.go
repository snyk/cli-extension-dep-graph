package orchestrator

import (
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/prune"
)

// toEffectiveGraph prunes a native result as legacy `snyk test` prunes the
// graphs its plugins return: always with -p, otherwise above the legacy path
// threshold. A graph that is still too large after pruning becomes the
// result's error, as TooManyVulnPaths fails that project in the legacy CLI.
func toEffectiveGraph(result *ecosystems.SCAResult, opts *ecosystems.SCAPluginOptions) {
	if result.DepGraph == nil {
		return
	}
	pruned, err := prune.EffectiveGraph(result.DepGraph, opts.Global.PruneRepeatedSubdependencies)
	if err != nil {
		if result.Error == nil {
			result.Error = err
		}
		result.DepGraph = nil
		return
	}
	result.DepGraph = pruned
}

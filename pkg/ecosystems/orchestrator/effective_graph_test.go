package orchestrator

import (
	"fmt"
	"testing"

	"github.com/snyk/dep-graph/go/pkg/depgraph"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
)

// layeredGraph links every node of a layer to every node of the next, so
// root paths multiply per layer: widths 10,20,20,10 give 1+10+200+4,000+40,000
// = 44,211 root paths, just over the legacy 40,000 threshold.
func layeredGraph(t *testing.T, widths ...int) *depgraph.DepGraph {
	t.Helper()
	b, err := depgraph.NewBuilder(&depgraph.PkgManager{Name: "gradle"}, &depgraph.PkgInfo{Name: "app", Version: "1.0.0"})
	require.NoError(t, err)
	parents := []string{b.GetRootNode().NodeID}
	for layer, width := range widths {
		ids := make([]string, width)
		for i := range ids {
			ids[i] = fmt.Sprintf("l%d-%d@1.0.0", layer, i)
			b.AddNode(ids[i], &depgraph.PkgInfo{Name: fmt.Sprintf("l%d-%d", layer, i), Version: "1.0.0"})
		}
		for _, parent := range parents {
			for _, id := range ids {
				require.NoError(t, b.ConnectNodes(parent, id))
			}
		}
		parents = ids
	}
	return b.Build()
}

// rootPaths counts root-originating paths the way @snyk/dep-graph's
// countPathsToRoot sums them over every package.
func rootPaths(dg *depgraph.DepGraph) int {
	deps := make(map[string][]string, len(dg.Graph.Nodes))
	for _, n := range dg.Graph.Nodes {
		for _, d := range n.Deps {
			deps[n.NodeID] = append(deps[n.NodeID], d.NodeID)
		}
	}
	var walk func(string) int
	walk = func(id string) int {
		total := 1
		for _, d := range deps[id] {
			total += walk(d)
		}
		return total
	}
	return walk(dg.Graph.RootNodeID)
}

func pkgNames(dg *depgraph.DepGraph) map[string]struct{} {
	names := make(map[string]struct{}, len(dg.Pkgs))
	for _, p := range dg.Pkgs {
		names[p.ID] = struct{}{}
	}
	return names
}

func hasPrunedNode(dg *depgraph.DepGraph) bool {
	for _, n := range dg.Graph.Nodes {
		if n.Info != nil && n.Info.Labels["pruned"] == "true" {
			return true
		}
	}
	return false
}

func resolveOne(t *testing.T, graph *depgraph.DepGraph, opts *ecosystems.SCAPluginOptions) ecosystems.SCAResult {
	t.Helper()
	r := &PluginRegistry{ictx: setupMockInvocationContext(t)}
	require.NoError(t, r.register(&mockPlugin{name: "gradle", results: []ecosystems.SCAResult{{DepGraph: graph, ProcessedFiles: []string{"build.gradle"}}}}))
	results := collectResults(r.ResolveDepgraphs("/test/dir", opts))
	require.Len(t, results, 1)
	return results[0]
}

func TestResolveDepgraphs_prunesNativeGraphAboveLegacyThreshold(t *testing.T) {
	graph := layeredGraph(t, 10, 20, 20, 10)
	require.Greater(t, rootPaths(graph), 40000)

	result := resolveOne(t, graph, ecosystems.NewPluginOptions())

	require.NoError(t, result.Error)
	require.NotNil(t, result.DepGraph)
	assert.LessOrEqual(t, rootPaths(result.DepGraph), 40000)
	assert.True(t, hasPrunedNode(result.DepGraph))
	assert.Equal(t, pkgNames(graph), pkgNames(result.DepGraph), "pruning must not drop a package")
}

func TestResolveDepgraphs_keepsNativeGraphAtOrBelowThreshold(t *testing.T) {
	graph := layeredGraph(t, 10, 20, 20)

	result := resolveOne(t, graph, ecosystems.NewPluginOptions())

	require.NoError(t, result.Error)
	assert.Same(t, graph, result.DepGraph)
}

func TestResolveDepgraphs_prunesSmallNativeGraphWithPruneFlag(t *testing.T) {
	graph := layeredGraph(t, 3, 3, 3, 3)
	opts, err := ecosystems.NewPluginOptionsFromRawFlags([]string{"test", "-p"})
	require.NoError(t, err)

	result := resolveOne(t, graph, opts)

	require.NoError(t, result.Error)
	require.NotNil(t, result.DepGraph)
	assert.Less(t, rootPaths(result.DepGraph), rootPaths(graph))
	assert.True(t, hasPrunedNode(result.DepGraph))
	assert.Equal(t, pkgNames(graph), pkgNames(result.DepGraph))
}

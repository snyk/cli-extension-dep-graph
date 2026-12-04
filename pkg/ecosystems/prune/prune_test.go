package prune

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/snyk/dep-graph/go/pkg/depgraph"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type edge struct{ from, to string }

// newGraph builds a graph whose nodes are named after their package ("a"
// is a@1.0.0) and whose root is "root". labels are set per node.
func newGraph(t *testing.T, edges []edge, labels map[string]map[string]string) *depgraph.DepGraph {
	t.Helper()
	b, err := depgraph.NewBuilder(&depgraph.PkgManager{Name: "gradle"}, &depgraph.PkgInfo{Name: "app", Version: "1.0.0"})
	require.NoError(t, err)
	id := func(name string) string {
		if name == "root" {
			return b.GetRootNode().NodeID
		}
		return name
	}
	for _, e := range edges {
		for _, n := range []string{e.from, e.to} {
			if n == "root" {
				continue
			}
			node := b.AddNode(n, &depgraph.PkgInfo{Name: strings.SplitN(n, "#", 2)[0], Version: "1.0.0"})
			if l, ok := labels[n]; ok {
				node.Info = &depgraph.NodeInfo{Labels: l}
			}
		}
	}
	for _, e := range edges {
		require.NoError(t, b.ConnectNodes(id(e.from), id(e.to)))
	}
	return b.Build()
}

// paths lists every root path as "a>b>c[pruned=true]", sorted, so graphs can be
// compared regardless of node IDs.
func paths(dg *depgraph.DepGraph) []string {
	nodes := make(map[string]depgraph.Node, len(dg.Graph.Nodes))
	for _, n := range dg.Graph.Nodes {
		nodes[n.NodeID] = n
	}
	pkgs := make(map[string]string, len(dg.Pkgs))
	for _, p := range dg.Pkgs {
		pkgs[p.ID] = p.Info.Name
	}
	var out []string
	var walk func(id, prefix string, onPath map[string]bool)
	walk = func(id, prefix string, onPath map[string]bool) {
		n := nodes[id]
		for _, d := range n.Deps {
			if onPath[d.NodeID] {
				continue
			}
			child := nodes[d.NodeID]
			label := ""
			if child.Info != nil && len(child.Info.Labels) > 0 {
				keys := make([]string, 0, len(child.Info.Labels))
				for k, v := range child.Info.Labels {
					keys = append(keys, k+"="+v)
				}
				slices.Sort(keys)
				label = "[" + strings.Join(keys, ",") + "]"
			}
			p := prefix + pkgs[child.PkgID] + label
			out = append(out, p)
			onPath[d.NodeID] = true
			walk(d.NodeID, p+">", onPath)
			delete(onPath, d.NodeID)
		}
	}
	walk(dg.Graph.RootNodeID, "", map[string]bool{dg.Graph.RootNodeID: true})
	slices.Sort(out)
	return out
}

func TestEffectiveGraph_keepsGraphAtOrBelowThreshold(t *testing.T) {
	// 1 root + a + b + c + c = 5 root paths.
	g := newGraph(t, []edge{{"root", "a"}, {"root", "b"}, {"a", "c"}, {"b", "c"}}, nil)

	got, err := effectiveGraph(g, false, 5, MaxPathCount)

	require.NoError(t, err)
	assert.Same(t, g, got)
}

func TestEffectiveGraph_prunesAboveThreshold(t *testing.T) {
	g := newGraph(t, []edge{{"root", "a"}, {"a", "b"}, {"a", "c"}, {"b", "c"}, {"c", "d"}}, nil)

	got, err := effectiveGraph(g, false, 6, MaxPathCount)

	require.NoError(t, err)
	assert.NotSame(t, g, got)
	assert.Equal(t, []string{"a", "a>b", "a>b>c", "a>b>c>d", "a>c[pruned=true]"}, paths(got))
}

func TestEffectiveGraph_requiredPrunesWithinTopLevelDependencyOnly(t *testing.T) {
	// c repeats below a, and again below the second top-level dependency e.
	g := newGraph(t, []edge{
		{"root", "a"}, {"root", "e"}, {"a", "b"}, {"a", "c"}, {"b", "c"}, {"c", "d"}, {"e", "c"},
	}, nil)

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	assert.Equal(t, []string{
		"a", "a>b", "a>b>c", "a>b>c>d", "a>c[pruned=true]",
		"e", "e>c", "e>c>d",
	}, paths(got))
}

func TestEffectiveGraph_leavesAreNeverPruned(t *testing.T) {
	g := newGraph(t, []edge{{"root", "a"}, {"a", "b"}, {"a", "c"}, {"b", "c"}}, nil)

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	assert.Equal(t, []string{"a", "a>b", "a>b>c", "a>c"}, paths(got))
}

func TestEffectiveGraph_cutsCycles(t *testing.T) {
	g := newGraph(t, []edge{{"root", "a"}, {"a", "b"}, {"b", "a"}, {"b", "c"}}, nil)

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	assert.Equal(t, []string{"a", "a>b", "a>b>a[pruned=cyclic]", "a>b>c"}, paths(got))
}

func TestEffectiveGraph_keepsLabelsOnExpandedAndPrunedNodes(t *testing.T) {
	g := newGraph(t, []edge{{"root", "a"}, {"a", "b"}, {"a", "c"}, {"b", "c"}, {"c", "d"}},
		map[string]map[string]string{"c": {"scope": "prod"}})

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	assert.Equal(t, []string{
		"a", "a>b", "a>b>c[scope=prod]", "a>b>c[scope=prod]>d", "a>c[pruned=true,scope=prod]",
	}, paths(got))
	assert.Equal(t, map[string]string{"scope": "prod"}, g.Graph.Nodes[3].Info.Labels, "input must not change")
}

func TestEffectiveGraph_keepsSameNameSiblings(t *testing.T) {
	// a#2 is a second node of package a below the same parent.
	g := newGraph(t, []edge{{"root", "x"}, {"x", "a"}, {"x", "a#2"}, {"a", "b"}}, map[string]map[string]string{"a#2": {"k": "v"}})

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	assert.Equal(t, []string{"x", "x>a", "x>a>b", "x>a[k=v]"}, paths(got))
}

func TestEffectiveGraph_sharesIdenticalSubtrees(t *testing.T) {
	g := newGraph(t, []edge{{"root", "a"}, {"root", "e"}, {"a", "c"}, {"e", "c"}, {"c", "d"}}, nil)

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	ids := make([]string, 0, len(got.Graph.Nodes))
	for _, n := range got.Graph.Nodes {
		ids = append(ids, n.NodeID)
	}
	slices.Sort(ids)
	assert.Equal(t, []string{"a@1.0.0", "c@1.0.0", "d@1.0.0", "e@1.0.0", "root-node"}, ids)
}

func TestEffectiveGraph_numbersDistinctNodesOfOnePackage(t *testing.T) {
	g := newGraph(t, []edge{{"root", "a"}, {"a", "b"}, {"a", "c"}, {"b", "c"}, {"c", "d"}}, nil)

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	var cIDs []string
	for _, n := range got.Graph.Nodes {
		if n.PkgID == "c@1.0.0" {
			cIDs = append(cIDs, n.NodeID)
		}
	}
	slices.Sort(cIDs)
	assert.Equal(t, []string{"c@1.0.0|1", "c@1.0.0|2"}, cIDs)
}

func TestEffectiveGraph_failsWhenStillTooLarge(t *testing.T) {
	g := newGraph(t, []edge{{"root", "a"}, {"root", "b"}, {"a", "c"}, {"b", "c"}}, nil)

	_, err := effectiveGraph(g, true, DepsThreshold, 4)

	var snykErr snyk_errors.Error
	require.ErrorAs(t, err, &snykErr)
	assert.Equal(t, "SNYK-CLI-0009", snykErr.ErrorCode)
}

func TestEffectiveGraph_isDeterministic(t *testing.T) {
	outputs := make([]string, 0, 5)
	for range 5 {
		g := newGraph(t, []edge{
			{"root", "a"}, {"root", "e"}, {"a", "b"}, {"a", "c"}, {"b", "c"}, {"c", "d"}, {"e", "c"},
		}, nil)
		got, err := EffectiveGraph(g, true)
		require.NoError(t, err)
		out, err := json.Marshal(got)
		require.NoError(t, err)
		outputs = append(outputs, string(out))
	}
	for i := range outputs {
		assert.Equal(t, outputs[0], outputs[i], fmt.Sprintf("run %d", i))
	}
}

// testdata/legacy_parity.json holds random graphs, some cyclic, with the root
// path count and the pruned root paths @snyk/dep-graph 2.16.4 (the version
// snyk/cli resolves) gives for them: countPathsToRoot summed over every
// package, and graphToDepTree with deduplicateWithinTopLevelDeps followed by
// depTreeToGraph, as snyk/cli's pruneGraph runs them.
func TestEffectiveGraph_matchesLegacyDepGraph(t *testing.T) {
	raw, err := os.ReadFile("testdata/legacy_parity.json")
	require.NoError(t, err)
	var cases []struct {
		Name        string          `json:"name"`
		Input       json.RawMessage `json:"input"`
		RootPaths   int             `json:"rootPaths"`
		PrunedPaths []string        `json:"prunedPaths"`
	}
	require.NoError(t, json.Unmarshal(raw, &cases))
	require.NotEmpty(t, cases)

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			g, err := depgraph.UnmarshalJSON(tc.Input)
			require.NoError(t, err)

			got, err := effectiveGraph(g, false, tc.RootPaths, MaxPathCount)
			require.NoError(t, err)
			assert.Same(t, g, got, "at the legacy root path count the graph is kept")
			got, err = effectiveGraph(g, false, tc.RootPaths-1, MaxPathCount)
			require.NoError(t, err)
			assert.NotSame(t, g, got, "one path over the threshold the graph is pruned")

			assert.Equal(t, tc.PrunedPaths, paths(got))
		})
	}
}

func TestEffectiveGraph_avoidsNodeIDCollisions(t *testing.T) {
	// b@1 has two distinct nodes (b@1|1, b@1|2); a package versioned "1|2"
	// would otherwise also be named b@1|2.
	b, err := depgraph.NewBuilder(&depgraph.PkgManager{Name: "npm"}, &depgraph.PkgInfo{Name: "app", Version: "1.0.0"})
	require.NoError(t, err)
	b.AddNode("odd", &depgraph.PkgInfo{Name: "b", Version: "1|2"})
	b.AddNode("b1", &depgraph.PkgInfo{Name: "b", Version: "1"})
	b.AddNode("b1-dev", &depgraph.PkgInfo{Name: "b", Version: "1"}).Info = &depgraph.NodeInfo{Labels: map[string]string{"scope": "dev"}}
	b.AddNode("x", &depgraph.PkgInfo{Name: "x", Version: "1"})
	for _, e := range []edge{{"root-node", "x"}, {"x", "odd"}, {"x", "b1"}, {"x", "b1-dev"}} {
		require.NoError(t, b.ConnectNodes(e.from, e.to))
	}
	g := b.Build()

	got, err := EffectiveGraph(g, true)

	require.NoError(t, err)
	seen := map[string]bool{}
	for _, n := range got.Graph.Nodes {
		assert.False(t, seen[n.NodeID], "duplicate node %s", n.NodeID)
		seen[n.NodeID] = true
	}
	assert.Len(t, got.Graph.Nodes, 5)
	assert.Equal(t, []string{"x", "x>b", "x>b", "x>b[scope=dev]"}, paths(got))
}

// Package prune trims a dep graph the way legacy `snyk test` and `snyk monitor`
// do before sending it, so graphs from the Go resolvers stay within the limits
// the Snyk API was tuned for.
//
// It ports pruneGraph from snyk/cli (src/lib/prune.ts), which round-trips the
// graph through @snyk/dep-graph's graphToDepTree with
// deduplicateWithinTopLevelDeps and back through depTreeToGraph.
package prune

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/snyk/dep-graph/go/pkg/depgraph"
	clierrors "github.com/snyk/error-catalog-golang-public/cli"
)

const (
	// DepsThreshold is snyk/cli's PRUNE_DEPS_THRESHOLD: a graph with more root
	// paths than this is pruned even without -p.
	DepsThreshold = 40000
	// MaxPathCount is snyk/cli's MAX_PATH_COUNT: a graph still above it after
	// pruning fails with TooManyVulnPaths.
	MaxPathCount = 1500000

	errPruningFmt = "pruning dep graph: %w"

	labelPruned  = "pruned"
	prunedRepeat = "true"
	prunedCycle  = "cyclic"
)

// EffectiveGraph returns the graph legacy `snyk test` would send: dg itself
// when pruning isn't required and dg has at most DepsThreshold root paths,
// otherwise a pruned copy. dg is never modified. It fails when the pruned
// graph still has more than MaxPathCount root paths. dg must not be nil.
func EffectiveGraph(dg *depgraph.DepGraph, required bool) (*depgraph.DepGraph, error) {
	return effectiveGraph(dg, required, DepsThreshold, MaxPathCount)
}

func effectiveGraph(dg *depgraph.DepGraph, required bool, threshold, maxPaths int) (*depgraph.DepGraph, error) {
	g := index(dg)
	if !required && !g.pathsExceed(threshold) {
		return dg, nil
	}
	pruned, err := g.dedupe()
	if err != nil {
		return nil, err
	}
	if index(pruned).pathsExceed(maxPaths) {
		return nil, clierrors.NewTooManyVulnerablePathsError(
			fmt.Sprintf("Too many vulnerable paths to process the project: more than %d paths remain after pruning.", maxPaths))
	}
	return pruned, nil
}

type graph struct {
	src   *depgraph.DepGraph
	root  string
	nodes map[string]*depgraph.Node
	pkgs  map[string]depgraph.PkgInfo
	deps  map[string][]string
}

// index reads the exported graph fields, so it doesn't need BuildGraph to have
// run. Repeated edges collapse, as graphlib collapses them in @snyk/dep-graph.
func index(dg *depgraph.DepGraph) *graph {
	g := &graph{
		src:   dg,
		root:  dg.Graph.RootNodeID,
		nodes: make(map[string]*depgraph.Node, len(dg.Graph.Nodes)),
		pkgs:  make(map[string]depgraph.PkgInfo, len(dg.Pkgs)),
		deps:  make(map[string][]string, len(dg.Graph.Nodes)),
	}
	for i := range dg.Pkgs {
		g.pkgs[dg.Pkgs[i].ID] = dg.Pkgs[i].Info
	}
	for i := range dg.Graph.Nodes {
		n := &dg.Graph.Nodes[i]
		g.nodes[n.NodeID] = n
		seen := make(map[string]struct{}, len(n.Deps))
		for _, d := range n.Deps {
			if _, dup := seen[d.NodeID]; dup {
				continue
			}
			seen[d.NodeID] = struct{}{}
			g.deps[n.NodeID] = append(g.deps[n.NodeID], d.NodeID)
		}
	}
	return g
}

// pathsExceed reports whether the root paths, summed over every node as
// countPathsToRoot sums them over every package, exceed limit. Paths that
// revisit a node are not counted, matching the cyclic-graph count; walking
// from the root stops after limit+1 paths, so the cost is bounded by limit.
func (g *graph) pathsExceed(limit int) bool {
	count := 0
	onPath := make(map[string]bool)
	var walk func(id string) bool
	walk = func(id string) bool {
		count++
		if count > limit {
			return true
		}
		onPath[id] = true
		defer delete(onPath, id)
		for _, dep := range g.deps[id] {
			if _, ok := g.nodes[dep]; !ok || onPath[dep] {
				continue
			}
			if walk(dep) {
				return true
			}
		}
		return false
	}
	if _, ok := g.nodes[g.root]; !ok {
		return false
	}
	return walk(g.root)
}

// treeNode is one distinct subtree of the deduplicated tree. Identical subtrees
// share one treeNode, as depTreeToGraph shares them through its subtree hash.
type treeNode struct {
	pkgID    string
	pkg      depgraph.PkgInfo
	info     *depgraph.NodeInfo
	children []int
	nodeID   string
}

type deduper struct {
	g      *graph
	nodes  []*treeNode
	byKey  map[string]int
	onPath map[string]bool
	// stubs caches childless subtrees (leaves and pruned stubs), which depend
	// on the node alone and make up most visits.
	stubs map[stubKey]int
}

type stubKey struct {
	nodeID, pruned string
}

// dedupe expands the graph into a tree, as graphToDepTree does with
// deduplicateWithinTopLevelDeps: below each top-level dependency a node's
// children are kept on its first visit only; later visits become leaves
// labeled pruned=true, and a node repeating an ancestor becomes a leaf
// labeled pruned=cyclic.
//
// Unlike graphToDepTree, which keys children by name and so keeps only one of
// two same-name siblings, every child is kept: pruning must not drop a
// dependency. The root node's info and the package manager are kept too.
func (g *graph) dedupe() (*depgraph.DepGraph, error) {
	d := &deduper{g: g, byKey: make(map[string]int), onPath: make(map[string]bool), stubs: make(map[stubKey]int)}
	root := g.nodes[g.root]
	if root == nil {
		return nil, fmt.Errorf("pruning dep graph: root node %q not found", g.root)
	}
	d.onPath[g.root] = true
	var topLevel []int
	for _, dep := range g.deps[g.root] {
		if _, ok := g.nodes[dep]; !ok {
			continue
		}
		topLevel = append(topLevel, d.visit(dep, make(map[string]struct{})))
	}
	return d.build(root, topLevel)
}

func (d *deduper) visit(id string, expanded map[string]struct{}) int {
	n := d.g.nodes[id]
	pkg := d.g.pkgs[n.PkgID]
	deps := d.g.deps[id]
	if len(deps) == 0 {
		return d.stub(id, "")
	}
	if d.onPath[id] {
		return d.stub(id, prunedCycle)
	}
	if _, seen := expanded[id]; seen {
		return d.stub(id, prunedRepeat)
	}
	expanded[id] = struct{}{}

	d.onPath[id] = true
	children := make([]int, 0, len(deps))
	for _, dep := range deps {
		if _, ok := d.g.nodes[dep]; !ok {
			continue
		}
		children = append(children, d.visit(dep, expanded))
	}
	delete(d.onPath, id)
	return d.intern(n.PkgID, pkg, n.Info, "", children)
}

func (d *deduper) stub(id, pruned string) int {
	key := stubKey{id, pruned}
	if idx, ok := d.stubs[key]; ok {
		return idx
	}
	n := d.g.nodes[id]
	idx := d.intern(n.PkgID, d.g.pkgs[n.PkgID], n.Info, pruned, nil)
	d.stubs[key] = idx
	return idx
}

// intern returns the one treeNode for a subtree, creating it on first sight.
// The key covers everything depTreeToGraph hashes (labels, version
// provenance, children) plus the package itself.
func (d *deduper) intern(pkgID string, pkg depgraph.PkgInfo, info *depgraph.NodeInfo, pruned string, children []int) int {
	info = withPrunedLabel(info, pruned)
	children = sortedChildren(d.nodes, children)

	var key strings.Builder
	key.WriteString(pkgID)
	key.WriteByte(0)
	key.WriteString(pkg.PackageURL)
	key.WriteByte(0)
	writeInfoKey(&key, info)
	for _, c := range children {
		key.WriteByte(0)
		key.WriteString(strconv.Itoa(c))
	}
	if idx, ok := d.byKey[key.String()]; ok {
		return idx
	}
	d.nodes = append(d.nodes, &treeNode{pkgID: pkgID, pkg: pkg, info: info, children: children})
	idx := len(d.nodes) - 1
	d.byKey[key.String()] = idx
	return idx
}

func withPrunedLabel(info *depgraph.NodeInfo, pruned string) *depgraph.NodeInfo {
	if pruned == "" {
		return info
	}
	out := &depgraph.NodeInfo{Labels: map[string]string{labelPruned: pruned}}
	if info != nil {
		out.VersionProvenance = info.VersionProvenance
		for k, v := range info.Labels {
			if k != labelPruned {
				out.Labels[k] = v
			}
		}
	}
	return out
}

func writeInfoKey(key *strings.Builder, info *depgraph.NodeInfo) {
	if info == nil {
		return
	}
	for _, k := range slices.Sorted(maps.Keys(info.Labels)) {
		key.WriteString(k)
		key.WriteByte(1)
		key.WriteString(info.Labels[k])
		key.WriteByte(1)
	}
	if vp := info.VersionProvenance; vp != nil {
		key.WriteByte(2)
		key.WriteString(vp.Type)
		key.WriteByte(1)
		key.WriteString(vp.Location)
		if vp.Property != nil {
			key.WriteByte(1)
			key.WriteString(vp.Property.Name)
		}
	}
}

// sortedChildren orders and de-duplicates children by package then subtree,
// as depTreeToGraph orders them by name, so output is deterministic.
func sortedChildren(nodes []*treeNode, children []int) []int {
	if len(children) == 0 {
		return nil
	}
	out := slices.Clone(children)
	slices.SortFunc(out, func(a, b int) int {
		if c := strings.Compare(nodes[a].pkgID, nodes[b].pkgID); c != 0 {
			return c
		}
		return a - b
	})
	return slices.Compact(out)
}

// build names nodes as depTreeToGraph's shortenNodeIds does: name@version for
// a package with one node, name@version|N when it has several.
func (d *deduper) build(root *depgraph.Node, topLevel []int) (*depgraph.DepGraph, error) {
	pkgManager := d.g.src.PkgManager
	rootPkg := d.g.pkgs[root.PkgID]
	b, err := depgraph.NewBuilder(&pkgManager, &rootPkg)
	if err != nil {
		return nil, fmt.Errorf(errPruningFmt, err)
	}
	rootID := b.GetRootNode().NodeID
	if root.Info != nil {
		b.GetRootNode().Info = root.Info
	}

	perBase := make(map[string]int)
	for _, n := range d.nodes {
		perBase[n.pkg.Name+"@"+n.pkg.Version]++
	}
	seq := make(map[string]int)
	used := map[string]bool{rootID: true}
	for _, n := range d.nodes {
		base := n.pkg.Name + "@" + n.pkg.Version
		n.nodeID = base
		if perBase[base] > 1 {
			seq[base]++
			n.nodeID = base + "|" + strconv.Itoa(seq[base])
		}
		// A version containing "|" can produce another package's ID; the
		// builder would then merge the two nodes.
		for used[n.nodeID] {
			seq[base]++
			n.nodeID = base + "|" + strconv.Itoa(seq[base])
		}
		used[n.nodeID] = true
		pkg := n.pkg
		b.AddNode(n.nodeID, &pkg, depgraph.WithNodeInfo(n.info))
	}
	for _, n := range d.nodes {
		for _, c := range n.children {
			if err := b.ConnectNodes(n.nodeID, d.nodes[c].nodeID); err != nil {
				return nil, fmt.Errorf(errPruningFmt, err)
			}
		}
	}
	for _, c := range sortedChildren(d.nodes, topLevel) {
		if err := b.ConnectNodes(rootID, d.nodes[c].nodeID); err != nil {
			return nil, fmt.Errorf(errPruningFmt, err)
		}
	}
	return b.Build(), nil
}

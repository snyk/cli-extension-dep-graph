package nuget

import (
	"context"
	"errors"
	"fmt"
	"strings"

	godepgraph "github.com/snyk/dep-graph/go/pkg/depgraph"
)

const pkgManager = "nuget"

// buildDepGraph builds the dep graph for one target framework of one project.
// targetsKey must come from matchTargetsKey — a project's framework moniker is
// not always the `targets` key.
//
// Mirrors snyk-nuget-plugin's v3 parser, minus the runtime-assembly version
// overrides it reads from the host SDK's PackageOverrides.txt: that needs a .NET
// SDK, so the versions the assets file resolved are reported instead. See
// CMPA-714.
func buildDepGraph(ctx context.Context, assets *projectAssets, rootName, targetsKey string) (*godepgraph.DepGraph, error) {
	rootVersion := assets.Project.Version
	if rootVersion == "" {
		rootVersion = defaultVersion
	}

	builder, err := godepgraph.NewBuilder(
		&godepgraph.PkgManager{Name: pkgManager},
		&godepgraph.PkgInfo{Name: rootName, Version: rootVersion},
	)
	if err != nil {
		return nil, fmt.Errorf("creating dep graph builder: %w", err)
	}

	target, ok := assets.Targets.Get(targetsKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s", errNoResolvedPackages, targetsKey)
	}

	g := &graphBuilder{
		edgeSet:    newEdgeSet(builder),
		resolved:   resolvePackages(&target),
		plannedSet: map[planKey]struct{}{},
	}

	direct := assets.directDependencies(targetsKey)

	// A framework the restore failed on cannot be trusted to describe its own
	// dependencies, so report why rather than the graph. The restore recorded
	// the reason.
	if err := restoreFailure(assets.Logs, targetsKey); err != nil {
		return nil, err
	}

	// Declared dependencies but no packages means the restore did not complete.
	// The root-only graph that falls out of that would read as "no
	// dependencies", which is worse than reporting the failure.
	if len(direct) > 0 && len(g.resolved) == 0 {
		return nil, fmt.Errorf("%w: %s", errNoResolvedPackages, targetsKey)
	}

	if err := g.addChildren(ctx, builder.GetRootNode().NodeID, direct, nil); err != nil {
		return nil, err
	}

	if err := g.finalizePrunedEdges(); err != nil {
		return nil, err
	}

	return builder.Build(), nil
}

// errNoResolvedPackages marks a target framework whose package set is missing or
// empty.
var errNoResolvedPackages = errors.New("no resolved packages for target framework")

// edge identifies a parent/child pair already connected in the graph.
type edge struct {
	parent string
	child  string
}

// edgeSet wraps a builder so that an edge is added at most once. Both .NET
// resolution paths walk a shared subtree once per route that reaches it, and
// Builder.ConnectNodes appends without checking, whereas the graphlib
// snyk-nuget-plugin builds on treats an edge as a set member. Without this the
// same dependency would appear several times in a node's deps.
type edgeSet struct {
	builder *godepgraph.Builder
	edges   map[edge]struct{}
}

func newEdgeSet(builder *godepgraph.Builder) *edgeSet {
	return &edgeSet{builder: builder, edges: make(map[edge]struct{})}
}

// connect adds an edge unless it is already present.
func (e *edgeSet) connect(parentNodeID, childNodeID string) error {
	pair := edge{parent: parentNodeID, child: childNodeID}
	if _, seen := e.edges[pair]; seen {
		return nil
	}

	if err := e.builder.ConnectNodes(parentNodeID, childNodeID); err != nil {
		return fmt.Errorf("connecting %s to %s: %w", parentNodeID, childNodeID, err)
	}

	e.edges[pair] = struct{}{}

	return nil
}

type planKey struct {
	parent string
	child  string
	pruned bool
}

type plannedEdge struct {
	parent string
	child  string
	info   *godepgraph.PkgInfo
	pruned bool
}

// graphBuilder records each parent/child decision once, in walk order, and
// emits the survivors after the walk. A pruned decision is dropped when the
// same parent also has a real edge. Each surviving edge stays where its own
// decision was first recorded.
type graphBuilder struct {
	*edgeSet
	resolved   map[string]resolvedPackage
	planned    []plannedEdge
	plannedSet map[planKey]struct{}
}

// addChildren records each dependency of parentNodeID and recurses.
//
// visited is copied once per call and then mutated across this parent's
// children, so a child is a pruned candidate when it appears among its own
// ancestors or among siblings already walked at this level. That asymmetry
// is upstream's and still chooses the candidate. The candidate is emitted
// only when no route records a real edge for the same pair, and a surviving
// edge stays at the position where this walk first recorded it.
func (g *graphBuilder) addChildren(
	ctx context.Context,
	parentNodeID string,
	childNames []string,
	visited map[string]struct{},
) error {
	// A shared subtree is re-walked once per path reaching it, matching upstream,
	// so a pathological file can run long. Cancellation is the way out; bounding
	// the work would diverge from upstream.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("resolving dependencies: %w", err)
	}

	local := make(map[string]struct{}, len(visited)+len(childNames))
	for id := range visited {
		local[id] = struct{}{}
	}

	for _, childName := range childNames {
		if isFilteredPackage(childName) {
			continue
		}

		// Expected rather than wrong: framework references such as
		// Microsoft.NETCore.App are declared but never resolved as packages.
		pkg, ok := g.resolved[strings.ToLower(childName)]
		if !ok {
			continue
		}

		info := &godepgraph.PkgInfo{Name: pkg.name, Version: pkg.version}
		childNodeID := pkgNodeID(pkg.name, pkg.version)

		if _, seen := local[childNodeID]; seen {
			g.plan(parentNodeID, childNodeID, info, true)
			continue
		}

		g.plan(parentNodeID, childNodeID, info, false)
		local[childNodeID] = struct{}{}

		if err := g.addChildren(ctx, childNodeID, pkg.deps.Keys(), local); err != nil {
			return err
		}
	}

	return nil
}

func (g *graphBuilder) plan(parent, child string, info *godepgraph.PkgInfo, pruned bool) {
	key := planKey{parent: parent, child: child, pruned: pruned}
	if _, ok := g.plannedSet[key]; ok {
		return
	}

	g.plannedSet[key] = struct{}{}
	g.planned = append(g.planned, plannedEdge{
		parent: parent,
		child:  child,
		info:   info,
		pruned: pruned,
	})
}

// finalizePrunedEdges emits recorded edges in first-seen order. A pruned
// decision is dropped only when the same parent has a real edge to that child.
func (g *graphBuilder) finalizePrunedEdges() error {
	hasReal := make(map[string]map[string]bool)
	for _, edge := range g.planned {
		if edge.pruned {
			continue
		}

		if hasReal[edge.parent] == nil {
			hasReal[edge.parent] = make(map[string]bool)
		}

		hasReal[edge.parent][edge.child] = true
	}

	for _, edge := range g.planned {
		if edge.pruned && hasReal[edge.parent][edge.child] {
			continue
		}

		childNodeID := edge.child
		if edge.pruned {
			childNodeID += prunedNodeSuffix
			g.builder.AddNode(childNodeID, edge.info, godepgraph.WithNodeInfo(&godepgraph.NodeInfo{
				Labels: map[string]string{prunedLabelKey: prunedLabelValue},
			}))
		} else {
			g.builder.AddNode(childNodeID, edge.info)
		}

		if err := g.connect(edge.parent, childNodeID); err != nil {
			return err
		}
	}

	return nil
}

// pkgNodeID is the graph identity of a package, matching the dep-graph
// library's own getPkgID.
func pkgNodeID(name, version string) string {
	return name + "@" + version
}

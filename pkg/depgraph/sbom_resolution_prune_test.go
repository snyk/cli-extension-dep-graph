package depgraph

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	dg "github.com/snyk/dep-graph/go/pkg/depgraph"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/workflow"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/configkeys"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/orchestrator"
)

// cargoTreeWithRepeat repeats c below the top-level dependency a, so pruning
// (-p) collapses its second occurrence into a pruned=true leaf.
const cargoTreeWithRepeat = "0app v1.0.0\n1a v1.0.0\n2b v1.0.0\n3c v1.0.0\n4d v1.0.0\n2c v1.0.0\n3d v1.0.0\n"

// Native graphs follow the graph mode of the legacy fallback: pruned when the
// caller asks for an effective graph (`snyk test`, or `snyk sbom` with its
// prune feature flag), kept whole otherwise.
func Test_handleSBOMResolution_nativeGraphFollowsCallerGraphMode(t *testing.T) {
	for _, tt := range []struct {
		name       string
		flags      map[string]any
		wantPruned bool
	}{
		{name: "snyk test", flags: map[string]any{workflow.FlagPrintEffectiveGraph: true}},
		{name: "snyk test -p", flags: map[string]any{
			workflow.FlagPrintEffectiveGraph: true, workflow.FlagPruneRepeatedSubdependencies: true,
		}, wantPruned: true},
		{name: "snyk sbom -p, prune flag off", flags: map[string]any{
			configkeys.KeepCallerGraphMode: true, workflow.FlagPruneRepeatedSubdependencies: true,
		}},
		{name: "snyk sbom -p, prune flag on", flags: map[string]any{
			configkeys.KeepCallerGraphMode: true, workflow.FlagPruneRepeatedSubdependencies: true,
			workflow.FlagPrintEffectiveGraph: true,
		}, wantPruned: true},
		// The legacy CLI skips pruning under --print-output-jsonl-with-errors.
		{name: "snyk sbom --allow-incomplete-sbom -p, prune flag on", flags: map[string]any{
			configkeys.KeepCallerGraphMode: true, workflow.FlagPruneRepeatedSubdependencies: true,
			workflow.FlagPrintOutputJsonlWithErrors: true, workflow.FlagPrintEffectiveGraphWithErrors: true,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc := setupTestContext(t, false)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = 'app'\nversion = '1.0.0'\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte("version = 3\n"), 0o600))
			fakeCargoTree(t, dir, cargoTreeWithRepeat)
			tc.config.Set(configuration.INPUT_DIRECTORY, dir)
			tc.config.Set(orchestrator.FlagCargoResolver.Key, true)
			applyFlags(tc.config, tt.flags)
			plugins, err := buildSCAPlugins(tc.invocationContext, nil, "")
			require.NoError(t, err)

			data, err := handleSBOMResolutionDI(tc.invocationContext, tc.config, &nopLogger, plugins[:1])

			require.NoError(t, err)
			require.Len(t, data, 1)
			payload, ok := data[0].GetPayload().([]byte)
			require.True(t, ok)
			var graph dg.DepGraph
			require.NoError(t, json.Unmarshal(payload, &graph))
			assert.Equal(t, tt.wantPruned, graphHasPrunedNode(&graph))
		})
	}
}

func graphHasPrunedNode(graph *dg.DepGraph) bool {
	for _, n := range graph.Graph.Nodes {
		if n.Info != nil && n.Info.Labels["pruned"] == "true" {
			return true
		}
	}
	return false
}

// fakeCargoTree stubs cargo so `cargo tree` prints tree for a single package.
func fakeCargoTree(t *testing.T, dir, tree string) {
	t.Helper()
	binaryDir := t.TempDir()
	metadata := fmt.Sprintf(`{"packages":[{"name":"app","version":"1.0.0","id":"app","manifest_path":%q}],"workspace_members":["app"],"workspace_root":%q}`,
		filepath.Join(dir, "Cargo.toml"), dir)
	script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\nmetadata) cat <<'CARGO_METADATA'\n%s\nCARGO_METADATA\n;;\n"+
		"tree) cat <<'CARGO_TREE'\n%sCARGO_TREE\n;;\nesac\n", metadata, tree)
	binaryPath := filepath.Join(binaryDir, "cargo")
	require.NoError(t, os.WriteFile(binaryPath, []byte(script), 0o600))
	require.NoError(t, os.Chmod(binaryPath, 0o700))
	t.Setenv("PATH", binaryDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

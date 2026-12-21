package uv

import (
	"context"
	"io"

	"github.com/snyk/dep-graph/go/pkg/depgraph"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/conversion"
)

// MockSBOMConverter is a test double for conversion.SBOMConverter. It records
// call args and returns the configured DepGraphs/Warnings/Err.
type MockSBOMConverter struct {
	DepGraphs []*depgraph.DepGraph
	Warnings  []conversion.Warning
	Err       error

	// Captured call args
	CalledOptions []conversion.ConvertSBOMOptions
	CalledSBOMs   [][]byte
}

func (m *MockSBOMConverter) ConvertSBOM(
	_ context.Context,
	sbom io.Reader,
	options conversion.ConvertSBOMOptions,
) ([]*depgraph.DepGraph, []conversion.Warning, error) {
	m.CalledOptions = append(m.CalledOptions, options)
	body, err := io.ReadAll(sbom)
	if err != nil {
		return nil, nil, err
	}
	m.CalledSBOMs = append(m.CalledSBOMs, body)
	return m.DepGraphs, m.Warnings, m.Err
}

var _ conversion.SBOMConverter = (*MockSBOMConverter)(nil)

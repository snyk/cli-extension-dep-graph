package pnpm

import (
	"testing"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/scatest"
)

func TestDiscoverLockFiles_RejectsSymlinkedRootLockfile(t *testing.T) {
	scatest.RequireRejectsSymlinkedManifest(t, pnpmLockFile, func(dir string) error {
		_, err := discoverLockFiles(t.Context(), logger.Nop(), dir, ecosystems.NewPluginOptions())
		return err
	})
}

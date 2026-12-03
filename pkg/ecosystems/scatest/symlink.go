package scatest

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	snykecosystems "github.com/snyk/error-catalog-golang-public/opensource/ecosystems"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RequireRejectsSymlinkedManifest checks that a plugin's default root-manifest
// discovery rejects name when it is a symlink, dangling or not, with the
// catalog's unprocessable-file error. discover must run that lookup on dir
// with no --file and no --all-projects.
func RequireRejectsSymlinkedManifest(t *testing.T, name string, discover func(dir string) error) {
	t.Helper()

	for _, tc := range []struct{ label, target string }{
		{"symlink", "real-" + name},
		{"dangling symlink", "missing-" + name},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "real-"+name), nil, 0o600))
			if err := os.Symlink(tc.target, filepath.Join(dir, name)); err != nil {
				t.Skipf("symlinks not supported on this platform: %v", err)
			}

			var snykErr snyk_errors.Error
			require.True(t, errors.As(discover(dir), &snykErr), "error should be a catalog error")
			assert.Equal(t, snykecosystems.NewUnprocessableFileError("").ErrorCode, snykErr.ErrorCode)
			assert.Contains(t, snykErr.Detail, "symbolic link")
		})
	}
}

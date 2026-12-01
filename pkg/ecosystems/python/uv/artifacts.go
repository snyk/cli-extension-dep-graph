package uv

import (
	"regexp"
	"strings"
)

// pythonArtifact is one published file of a Python package: an sdist or a
// wheel.
type pythonArtifact struct {
	Filename string
	URL      string
	// Hashes maps an algorithm name, in any spelling
	// componentmetadata.CanonicalAlgorithm accepts, to its hex digest.
	Hashes map[string]string
}

var universalWheel = regexp.MustCompile(`(?i)-none-any\.whl$`)

// selectPythonArtifact picks the file a node's labels describe: the only
// file, else the universal wheel, else the sdist, else none.
func selectPythonArtifact(files []pythonArtifact) (pythonArtifact, bool) {
	if len(files) == 1 {
		return files[0], true
	}
	for _, f := range files {
		if universalWheel.MatchString(f.Filename) {
			return f, true
		}
	}
	for _, f := range files {
		lower := strings.ToLower(f.Filename)
		if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".zip") {
			return f, true
		}
	}
	return pythonArtifact{}, false
}

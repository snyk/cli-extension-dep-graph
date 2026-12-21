package pip

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/snyk/error-catalog-golang-public/opensource/ecosystems"
	"github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/childenv"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
)

// Report represents the minimal JSON output from pip install --report
// needed to build a dependency graph.
type Report struct {
	Install []InstallItem `json:"install"`
}

// InstallItem represents a single package in the pip install report.
type InstallItem struct {
	Metadata        PackageMetadata `json:"metadata"`
	Requested       bool            `json:"requested"`        // True if explicitly requested in requirements
	RequestedExtras []string        `json:"requested_extras"` //nolint:tagliatelle // pip's JSON output uses snake_case
	// DownloadInfo describes the exact file pip picked for this machine. It is
	// read only for --include-component-metadata labels.
	DownloadInfo *DownloadInfo `json:"download_info,omitempty"` //nolint:tagliatelle // pip's JSON output uses snake_case
}

// DownloadInfo is pip's direct URL data for an install item (PEP 610). Only
// archive installs describe a single file: VCS and directory installs carry
// vcs_info or dir_info instead, and their URL names a repository or folder.
type DownloadInfo struct {
	URL         string       `json:"url"`
	ArchiveInfo *ArchiveInfo `json:"archive_info,omitempty"` //nolint:tagliatelle // pip's JSON output uses snake_case
}

// ArchiveInfo holds the archive's digests. Hashes (algorithm to hex digest)
// appears from pip 23.0; Hash ("<alg>=<hex>") is on every version and
// deprecated, so it is read only when Hashes is empty.
type ArchiveInfo struct {
	Hash   string            `json:"hash,omitempty"`
	Hashes map[string]string `json:"hashes,omitempty"`
}

// IsDirectDependency returns true if this package is a direct dependency.
func (item *InstallItem) IsDirectDependency() bool {
	return item.Requested
}

// PackageMetadata contains the package name, version, and dependencies.
//
//nolint:tagliatelle // requires_dist is the field name used by pip's JSON output
type PackageMetadata struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	RequiresDist []string `json:"requires_dist"` // List of dependencies (e.g., "urllib3 (<3,>=1.21.1)")
}

func (p *PackageMetadata) GetNormalizePackageName() string {
	normalized := strings.ToLower(p.Name)
	normalized = strings.ReplaceAll(normalized, "_", "-")
	return normalized
}

func (p *PackageMetadata) GetNormalizeVersion() string {
	if p.Version == "" {
		return "?"
	}
	return p.Version
}

// GetInstallReport runs pip install with --dry-run and --report flags to get
// a JSON report of what would be installed from a requirements file.
func GetInstallReport(
	ctx context.Context,
	log logger.Logger,
	requirementsFile string,
	noBuildIsolation bool,
	extraArgs ...string,
) (*Report, error) {
	return GetInstallReportWithExecutor(ctx, log, requirementsFile, noBuildIsolation, &DefaultExecutor{}, extraArgs...)
}

// GetInstallReportWithExecutor is a testable version that accepts a CommandExecutor.
func GetInstallReportWithExecutor(
	ctx context.Context,
	log logger.Logger,
	requirementsFile string,
	noBuildIsolation bool,
	executor CommandExecutor,
	extraArgs ...string,
) (*Report, error) {
	if requirementsFile == "" {
		return nil, fmt.Errorf("requirements file path cannot be empty")
	}
	return runPipInstall(ctx, log, []string{"-r", requirementsFile}, nil, noBuildIsolation, executor, extraArgs)
}

// GetInstallReportFromPackages runs pip install with --dry-run and --report flags,
// passing packages directly as command arguments instead of using a requirements file.
// Constraints are passed via stdin using /dev/stdin as the constraint file path.
func GetInstallReportFromPackages(
	ctx context.Context,
	log logger.Logger,
	packages, constraints []string,
	noBuildIsolation bool,
	extraArgs ...string,
) (*Report, error) {
	return GetInstallReportFromPackagesWithExecutor(ctx, log, packages, constraints, noBuildIsolation, &DefaultExecutor{}, extraArgs...)
}

// GetInstallReportFromPackagesWithExecutor is a testable version that accepts a CommandExecutor.
func GetInstallReportFromPackagesWithExecutor(
	ctx context.Context,
	log logger.Logger,
	packages, constraints []string,
	noBuildIsolation bool,
	executor CommandExecutor,
	extraArgs ...string,
) (*Report, error) {
	if len(packages) == 0 {
		return nil, fmt.Errorf("packages list cannot be empty")
	}
	return runPipInstall(ctx, log, packages, constraints, noBuildIsolation, executor, extraArgs)
}

// runPipInstall executes pip install --dry-run and returns the parsed report.
// It runs pip install with the following flags:
//   - --dry-run: Don't actually install anything
//   - --ignore-installed: Show all packages, not just new ones
//   - --report -: Output JSON report to stdout (dash means stdout)
//   - --quiet: Suppress non-error output (except the report)
//   - --no-build-isolation: Disable build isolation when noBuildIsolation is true
//   - --index-url: Custom PyPI index (if PIP_TEST_INDEX_URL is set)
//   - extraArgs, last: the user's arguments after "--"
func runPipInstall(
	ctx context.Context,
	log logger.Logger,
	packageArgs, constraints []string,
	noBuildIsolation bool,
	executor CommandExecutor,
	extraArgs []string,
) (*Report, error) {
	args := []string{
		"install",
		"--dry-run",
		"--ignore-installed",
		"--report", "-",
		"--quiet",
	}

	args = append(args, packageArgs...)

	// Add constraints via /dev/stdin if we have any
	var stdinData string
	if len(constraints) > 0 {
		args = append(args, "-c", "/dev/stdin")
		stdinData = strings.Join(constraints, "\n")
	}

	if noBuildIsolation {
		args = append(args, "--no-build-isolation")
	}

	// Add custom index URL from environment variable (for testing with devpi/custom index)
	if indexURL := os.Getenv("PIP_TEST_INDEX_URL"); indexURL != "" {
		args = append(args, "--index-url", indexURL)
	}

	args = append(args, extraArgs...)

	output, err := executor.Execute(ctx, stdinData, pipBinary, args...)
	if err != nil {
		return nil, classifyPipError(ctx, log, err)
	}

	var report Report
	if err := json.Unmarshal(output, &report); err != nil {
		return nil, fmt.Errorf("failed to parse pip report: %w", err)
	}

	return &report, nil
}

// pipBinary is the command the pip resolvers ask an executor to run.
const pipBinary = "pip"

// CommandExecutor is an interface for executing commands.
// This allows for dependency injection and easier testing.
type CommandExecutor interface {
	Execute(ctx context.Context, stdin, name string, args ...string) ([]byte, error)
}

// DefaultExecutor uses os/exec to run commands.
type DefaultExecutor struct {
	// Dir is the working directory; empty means the process's.
	Dir string
	// Interpreter, when set, runs a call to pip as `<interpreter> -m pip`; empty runs `pip`.
	Interpreter []string
}

// Execute runs a command with optional stdin input and returns its stdout output.
func (e *DefaultExecutor) Execute(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	if name == pipBinary && len(e.Interpreter) > 0 {
		args = slices.Concat(e.Interpreter[1:], []string{"-m", "pip"}, args)
		name = e.Interpreter[0]
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = e.Dir
	env, err := childenv.Environ(cmd.Dir)
	if err != nil {
		return nil, fmt.Errorf("prepare %s command: %w", name, err)
	}
	cmd.Env = env

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}

	if err := cmd.Run(); err != nil {
		return nil, &pipError{
			err:    err,
			stderr: stderr.String(),
		}
	}

	return stdout.Bytes(), nil
}

// pipError wraps an error with stderr output from pip.
type pipError struct {
	err    error
	stderr string
}

func (e *pipError) Error() string {
	return fmt.Sprintf("%v (stderr: %s)", e.err, e.stderr)
}

func (e *pipError) Unwrap() error {
	return e.err
}

// classifyPipError analyzes pip error output and returns appropriate error catalog error.
//
//nolint:gocyclo // Error classification requires checking multiple patterns sequentially
func classifyPipError(ctx context.Context, log logger.Logger, err error) error {
	// Check for context cancellation or timeout early
	if errors.Is(ctx.Err(), context.Canceled) {
		// User-initiated cancellation (e.g., Ctrl+C) - not a catalog error
		return fmt.Errorf("pip install canceled: %w", ctx.Err())
	} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// Timeout - use catalog timeout error
		return snyk.NewTimeoutError(
			"Pip install timed out",
			snyk_errors.WithCause(ctx.Err()),
		)
	}

	var pipErr *pipError
	if !errors.As(err, &pipErr) {
		// Not a pip error, return as-is
		return fmt.Errorf("pip install failed: %w", err)
	}

	stderr := pipErr.stderr

	if strings.Contains(stderr, "No module named pip") {
		return ecosystems.NewInstallationFailureError(
			fmt.Sprintf("pip is not installed for the Python interpreter it runs under: %s", stderr),
			snyk_errors.WithCause(errors.New(stderr)),
		)
	}

	// Check for syntax errors in requirements.txt
	if strings.Contains(stderr, "Invalid requirement") ||
		strings.Contains(stderr, "Could not parse") ||
		strings.Contains(stderr, "invalid requirement") ||
		strings.Contains(stderr, "InvalidVersion") ||
		strings.Contains(stderr, "Invalid version") {
		return ecosystems.NewSyntaxIssuesError(
			fmt.Sprintf("Invalid syntax in requirements file: %s", stderr),
			snyk_errors.WithCause(errors.New(stderr)),
		)
	}

	// Prefer Python version mismatch over package-not-found when pip ignored the
	// exact requested pin for Requires-Python. pip emits both messages for that
	// case; matching on bare "Requires-Python" is too broad (older Pythons print
	// Ignored…Requires-Python for unrelated packages even when the pin is missing).
	if pinnedRequirementIgnoredForPythonVersion(stderr) {
		return ecosystems.NewPipUnsupportedPythonVersionError(
			fmt.Sprintf("Python version mismatch: %s", stderr),
			snyk_errors.WithCause(errors.New(stderr)),
		)
	}

	// Check for package not found errors. Pip often prints this after a private-index
	// 401/403/TLS failure, so when those signals are present keep SNYK-OS-PYTHON-0004
	// but hint that authentication was the likely cause. Auth detection only runs on this
	// branch, so a Requires-Python classification that wins earlier keeps precedence.
	if strings.Contains(stderr, "Could not find a version") ||
		strings.Contains(stderr, "No matching distribution") ||
		strings.Contains(stderr, "Could not find a version that satisfies") {
		msg := fmt.Sprintf("Package not found: %s", stderr)
		if looksLikePrivateIndexAuthFailure(stderr) {
			msg = msg + "\n" + privateIndexAuthHint
		}
		return ecosystems.NewPythonPackageNotFoundError(
			msg,
			snyk_errors.WithCause(errors.New(stderr)),
		)
	}

	// Check for Python version mismatch
	if strings.Contains(stderr, "requires Python") ||
		strings.Contains(stderr, "Requires-Python") {
		return ecosystems.NewPipUnsupportedPythonVersionError(
			fmt.Sprintf("Python version mismatch: %s", stderr),
			snyk_errors.WithCause(errors.New(stderr)),
		)
	}

	// Check for conflicting requirements
	if strings.Contains(stderr, "Conflict") ||
		strings.Contains(stderr, "conflicting") ||
		strings.Contains(stderr, "incompatible") {
		return ecosystems.NewPythonVersionConfictError(
			fmt.Sprintf("Conflicting package requirements: %s", stderr),
			snyk_errors.WithCause(errors.New(stderr)),
		)
	}

	// Generic installation failure - try to extract package name for cleaner error message
	if pkgName := extractFailedPackageName(stderr); pkgName != "" {
		// Log full error details before returning shortened error
		if log != nil {
			log.Error(ctx, "Pip install failed - full error output",
				logger.Attr("package", pkgName),
				logger.Attr("full_stderr", stderr))
		}
		return ecosystems.NewInstallationFailureError(
			fmt.Sprintf("Failed to install package '%s'. Check that the package version is compatible with your current Python version.", pkgName),
			snyk_errors.WithCause(errors.New(stderr)),
		)
	}

	return ecosystems.NewInstallationFailureError(
		fmt.Sprintf("Pip install failed: %s", stderr),
		snyk_errors.WithCause(errors.New(stderr)),
	)
}

// privateIndexAuthHint is appended to SNYK-OS-PYTHON-0004 when pip's package-not-found
// output also shows that a private index rejected credentials or failed TLS verification.
// There is no Python-specific private-index catalog error; Go/npm/NuGet credential codes
// would mislead, so the code stays 0004 with this hint. The wording covers both auth and
// certificate/trust failures, which pip surfaces the same way.
const privateIndexAuthHint = "pip could not reach a package index (authentication or TLS failure): " +
	"check the index URL, credentials (pip.conf, PIP_INDEX_URL, netrc or your integration's registry credentials), " +
	"and TLS/certificate trust (custom CA or CERTIFICATE_VERIFY_FAILED)."

// looksLikePrivateIndexAuthFailure reports whether pip stderr shows an index authentication
// or TLS failure. Patterns require pip's own phrasing (for example "401 Error"), not a bare
// "401"/"403", which appear in version numbers, ports and URLs.
func looksLikePrivateIndexAuthFailure(stderr string) bool {
	if strings.Contains(stderr, "401 Error") ||
		strings.Contains(stderr, "403 Client Error") ||
		strings.Contains(stderr, "Credentials not correct") ||
		strings.Contains(stderr, "Unauthorized for url") ||
		strings.Contains(stderr, "SSLError") ||
		strings.Contains(stderr, "CERTIFICATE_VERIFY_FAILED") {
		return true
	}
	return containsStatusPhrase(stderr, "Client Error: 40") ||
		containsStatusPhrase(stderr, "HTTP error 40")
}

// containsStatusPhrase reports whether stderr contains prefix immediately followed by a digit
// (for example prefix "Client Error: 40" matches "Client Error: 401").
func containsStatusPhrase(stderr, prefix string) bool {
	for {
		i := strings.Index(stderr, prefix)
		if i < 0 {
			return false
		}
		rest := stderr[i+len(prefix):]
		if rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			return true
		}
		stderr = stderr[i+1:]
	}
}

// pinnedRequirementRE captures name==version from pip's "Could not find a version…"
// line, stopping before whitespace or a PEP 508 marker (';').
var pinnedRequirementRE = regexp.MustCompile(
	`Could not find a version that satisfies the requirement ([^;\s]+)==([^;\s]+)`)

// pinnedRequirementIgnoredForPythonVersion reports whether pip's stderr shows that
// the exact pin from "Could not find a version that satisfies the requirement name==X"
// was listed among versions ignored for a different Python version. Matching only the
// pin's version (as a whole "X Requires-Python" token) keeps unrelated
// Ignored…Requires-Python noise from flipping a true package-not-found into a
// version-mismatch error.
func pinnedRequirementIgnoredForPythonVersion(stderr string) bool {
	const ignoredMarker = "Ignored the following versions that require a different python version"
	if !strings.Contains(stderr, ignoredMarker) {
		return false
	}
	m := pinnedRequirementRE.FindStringSubmatch(stderr)
	if m == nil {
		return false
	}
	version := m[2]
	// Bound the version token so "1.0" does not match inside "11.0 Requires-Python".
	ignoredVersionRE := regexp.MustCompile(`(?:^|[^0-9A-Za-z.+_-])` + regexp.QuoteMeta(version) + ` Requires-Python`)
	return ignoredVersionRE.MatchString(stderr)
}

// extractFailedPackageName attempts to extract the package name from pip error output.
// It looks for common error patterns like:
// - "ERROR: Failed to build 'package' when..."
// - "ERROR: Failed building wheel for package"
// - "ERROR: Could not build wheels for package"
// - "╰─> package" (metadata-generation-failed errors).
func extractFailedPackageName(stderr string) string {
	// Pattern: "╰─> package" (appears in metadata-generation-failed errors)
	// This pattern is checked first as it's the most specific and cleanest
	// Use LastIndex to get the last occurrence, as the pattern may appear multiple times
	// (e.g., "╰─> [10 lines of output]" followed by "╰─> pandas")
	if idx := strings.LastIndex(stderr, "╰─> "); idx != -1 {
		start := idx + len("╰─> ")
		// Find the end of the package name (whitespace or newline)
		end := strings.IndexAny(stderr[start:], " \n\r\t")
		var pkgName string
		if end == -1 {
			// Package name goes to end of string
			pkgName = strings.TrimSpace(stderr[start:])
		} else {
			pkgName = strings.TrimSpace(stderr[start : start+end])
		}
		// Filter out patterns like "[10 lines of output]"
		if pkgName != "" && !strings.HasPrefix(pkgName, "[") {
			return pkgName
		}
	}

	// Pattern: "Failed to build 'package' when"
	if idx := strings.Index(stderr, "Failed to build '"); idx != -1 {
		start := idx + len("Failed to build '")
		if end := strings.Index(stderr[start:], "'"); end != -1 {
			return stderr[start : start+end]
		}
	}

	// Pattern: "Failed building wheel for package"
	if idx := strings.Index(stderr, "Failed building wheel for "); idx != -1 {
		start := idx + len("Failed building wheel for ")
		end := strings.IndexAny(stderr[start:], " \n,")
		if end == -1 {
			// Package name goes to end of string
			return strings.TrimSpace(stderr[start:])
		}
		return stderr[start : start+end]
	}

	// Pattern: "Could not build wheels for package"
	if idx := strings.Index(stderr, "Could not build wheels for "); idx != -1 {
		start := idx + len("Could not build wheels for ")
		end := strings.IndexAny(stderr[start:], " \n,")
		if end == -1 {
			// Package name goes to end of string
			return strings.TrimSpace(stderr[start:])
		}
		return stderr[start : start+end]
	}

	return ""
}

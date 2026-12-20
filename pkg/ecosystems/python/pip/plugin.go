package pip

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"

	snyk_ecosystems "github.com/snyk/error-catalog-golang-public/opensource/ecosystems"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/childenv"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/discovery"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/metadata"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
)

const (
	PluginName            = "pip"
	pkgManagerName        = "pip"
	requirementsFile      = "requirements.txt"
	maxConcurrentInstalls = 5
	logFieldFile          = "file"
)

type Plugin struct{}

func (p Plugin) GetName() string {
	return PluginName
}

// DetectionGlobs implements ecosystems.SCAPlugin.
func (p Plugin) DetectionGlobs() []string {
	return []string{requirementsFile}
}

// InputGlobs implements ecosystems.SCAPlugin. Requirements files include others
// with -r and -c under any name, and a local path requirement is read from its
// project files.
func (p Plugin) InputGlobs() []string {
	return []string{"*.txt", "pyproject.toml", "setup.py", "setup.cfg"}
}

// Compile-time check to ensure Plugin implements SCAPlugin interface.
var _ ecosystems.SCAPlugin = (*Plugin)(nil)

// BuildDepGraphsFromDir discovers and builds dependency graphs for
// Python pip projects. Build work runs concurrently (bounded by
// maxConcurrentInstalls) but onGraph invocations are serialized under
// a mutex to satisfy the SCAPlugin contract — callbacks need not be
// goroutine-safe.
func (p Plugin) BuildDepGraphsFromDir(
	ctx context.Context, log logger.Logger, dir string, options *ecosystems.SCAPluginOptions,
	onGraph ecosystems.OnGraphFunc,
) error {
	if log == nil {
		log = logger.Nop()
	}

	// With component metadata, --file claims only requirements.txt; the legacy
	// plugin owns the rest. Without it, --file is used as given.
	if tf := options.Global.TargetFile; tf != nil && options.Global.IncludeComponentMetadata &&
		filepath.Base(*tf) != requirementsFile {
		log.Info(ctx, "Skipping pip plugin", logger.Attr("targetFile", *tf), logger.Attr("reason", "not a 'requirements.txt' file"))
		return nil
	}

	// Discover requirements.txt files
	files, err := p.discoverRequirementsFiles(ctx, log, dir, options)
	if err != nil {
		return fmt.Errorf("failed to discover requirements files: %w", err)
	}

	if len(files) == 0 {
		log.Info(ctx, "No requirements.txt files found", logger.Attr("dir", dir))
		return nil
	}

	pythonVersions := PythonVersionsByWorkingDirUsing(dir, files, options, commandInterpreter(options))
	if err := PluginProbeError(pythonVersions, options); err != nil {
		return fmt.Errorf("failed to detect Python version: %w", err)
	}

	// emitMu serializes onGraph calls; the first non-nil onGraph error
	// is captured and surfaced to errgroup to cancel sibling builds.
	var emitMu sync.Mutex

	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(maxConcurrentInstalls)

	for _, file := range files {
		g.Go(func() error {
			projectName := GetProjectName(file.RelPath, dir, options.Global.ProjectName)
			workDir := WorkingDir(dir, file, options)
			var result ecosystems.SCAResult
			var err error
			if probe := pythonVersions[workDir]; probe.Err != nil {
				err = fmt.Errorf("failed to detect Python version: %w", probe.Err)
			} else {
				result, err = p.buildDepGraphFromFile(ctx, log, file, workDir, probe.Version, options, projectName)
			}
			if err != nil {
				attrs := []logger.Field{
					logger.Attr(logFieldFile, file.RelPath),
					logger.Err(err),
				}

				var snykErr snyk_errors.Error
				if errors.As(err, &snykErr) && snykErr.Detail != "" {
					attrs = append(attrs, logger.Attr("detail", snykErr.Detail))
				}

				log.Error(ctx, "Failed to build dependency graph", attrs...)

				result = ecosystems.SCAResult{
					ProjectDescriptor: identity.ProjectDescriptor{
						Identity: identity.ProjectIdentity{
							ProjectType: pkgManagerName,
						},
					},
					Error: err,
				}
			}
			result.ProcessedFiles = []string{file.RelPath}

			emitMu.Lock()
			defer emitMu.Unlock()
			return onGraph(result)
		})
	}

	if err := g.Wait(); err != nil {
		return fmt.Errorf("error building dependency graphs: %w", err)
	}
	return nil
}

// discoverRequirementsFiles finds requirements.txt files based on the provided options.
func (p Plugin) discoverRequirementsFiles(
	ctx context.Context, log logger.Logger, dir string, options *ecosystems.SCAPluginOptions,
) ([]discovery.FindResult, error) {
	var findOpts []discovery.FindOption

	switch {
	case options.Global.TargetFile != nil:
		// Use specific target file if provided
		findOpts = []discovery.FindOption{
			discovery.WithTargetFile(*options.Global.TargetFile),
		}
	case options.Global.AllProjects:
		// Find all requirements.txt files recursively
		// Exclude common directories to avoid scanning unnecessary paths
		defaultExcludes := []string{".*", "__pycache__", "*.egg-info", "dist", "build", "venv"}
		excludes := make([]string, 0, len(defaultExcludes)+len(options.Global.Exclude)+len(options.Global.ExcludePaths))
		excludes = append(excludes, defaultExcludes...)
		excludes = append(excludes, options.Global.Exclude...)
		excludes = append(excludes, options.Global.ExcludePaths...)
		findOpts = []discovery.FindOption{
			discovery.WithInclude(requirementsFile),
			discovery.WithExcludes(excludes...),
			discovery.WithMaxDepth(options.Global.DetectionDepth),
		}
	default:
		// Default: find requirements.txt at root only
		findOpts = []discovery.FindOption{
			discovery.WithTargetFile(requirementsFile),
		}
	}

	files, err := discovery.FindFiles(ctx, log, dir, findOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to find files: %w", err)
	}
	return files, nil
}

// GetProjectName determines the project name based on the file path.
// It uses the directory name containing the file. For example:
//   - "project/test/requirements.txt" -> "test"
//   - "project/requirements.txt" -> "project"
//   - "requirements.txt" (with scanDir="/path/to/myproject") -> "myproject"
func GetProjectName(filePath, scanDir string, override *string) string {
	if override != nil && *override != "" {
		return *override
	}

	// Extract the directory name from the file path
	dir := filepath.Dir(filePath)
	projectName := filepath.Base(dir)

	// If we're at the root or the directory name is ".", use the scan directory name
	if projectName == "." || projectName == "/" || projectName == "" {
		return filepath.Base(scanDir)
	}

	return projectName
}

// buildDepGraphFromFile builds a dependency graph from a requirements.txt file.
func (p Plugin) buildDepGraphFromFile(
	ctx context.Context,
	log logger.Logger,
	file discovery.FindResult,
	workDir, pythonVersion string,
	options *ecosystems.SCAPluginOptions,
	projectName string,
) (ecosystems.SCAResult, error) {
	log.Debug(ctx, "Building dependency graph",
		logger.Attr(logFieldFile, file.RelPath),
		logger.Attr("python_version", pythonVersion),
		logger.Attr("project_name", projectName))

	// Get pip install report (dry-run, no actual installation)
	report, err := GetInstallReportWithExecutor(ctx, log, file.Path, options.Python.NoBuildIsolation,
		&DefaultExecutor{Dir: workDir, Interpreter: commandInterpreter(options)}, options.Global.BuildToolArgs...)
	if err != nil {
		return ecosystems.SCAResult{}, fmt.Errorf("failed to get pip install report for %s: %w", file.RelPath, err)
	}

	// Convert report to dependency graph
	depGraph, err := report.ToDependencyGraph(ctx, log, projectName, GraphOptions(options)...)
	if err != nil {
		return ecosystems.SCAResult{}, fmt.Errorf("failed to convert pip report to dependency graph for %s: %w", file.RelPath, err)
	}

	log.Debug(ctx, "Successfully built dependency graph",
		logger.Attr(logFieldFile, file.RelPath))

	var rootName string
	if rootPkg := depGraph.GetRootPkg(); rootPkg != nil {
		rootName = rootPkg.Info.Name
	}

	return ecosystems.SCAResult{
		DepGraph: depGraph,
		ProjectDescriptor: identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				ProjectType:       pkgManagerName,
				RootComponentName: rootName,
			},
		},
		ResolverMetadata: &ecosystems.ResolverMetadata{
			PluginName: PluginName,
			VersionBuildInfo: map[string]string{
				metadata.PythonVersion: pythonVersion,
			},
			NormalisedTargetFile: file.RelPath,
		},
	}, nil
}

// GraphOptions maps plugin options onto ToDependencyGraph options, so the
// pip and pipenv plugins label graphs the same way.
func GraphOptions(options *ecosystems.SCAPluginOptions) []GraphOption {
	if options.Global.IncludeComponentMetadata {
		return []GraphOption{WithComponentMetadata()}
	}
	return nil
}

// WorkingDir is where pip runs for a manifest, since pip resolves `-e .` and
// bare paths against it. Without component metadata it is empty (the
// process's working directory); with it, the scan root, or the manifest's own
// directory for a sub-manifest found by --all-projects.
func WorkingDir(root string, file discovery.FindResult, options *ecosystems.SCAPluginOptions) string {
	if !options.Global.IncludeComponentMetadata {
		return ""
	}
	if options.Global.TargetFile == nil && filepath.Dir(file.RelPath) != "." {
		return filepath.Dir(file.Path)
	}
	if abs, err := filepath.Abs(root); err == nil {
		return abs
	}
	return root
}

// PythonVersion is one working directory's probed Python version, or why the
// probe failed.
type PythonVersion struct {
	Version string
	Err     error
}

// PythonVersionsByWorkingDir probes the Python version once per directory pip
// will run in (see WorkingDir). A failed probe is recorded, not returned, so
// the caller decides what it fails.
func PythonVersionsByWorkingDir(root string, files []discovery.FindResult, options *ecosystems.SCAPluginOptions) map[string]PythonVersion {
	return PythonVersionsByWorkingDirUsing(root, files, options, nil)
}

// PythonVersionsByWorkingDirUsing is PythonVersionsByWorkingDir with the probe
// run by interpreter; nil tries python3, then python.
func PythonVersionsByWorkingDirUsing(
	root string,
	files []discovery.FindResult,
	options *ecosystems.SCAPluginOptions,
	interpreter []string,
) map[string]PythonVersion {
	versions := make(map[string]PythonVersion, 1)
	for _, file := range files {
		workDir := WorkingDir(root, file, options)
		if _, ok := versions[workDir]; ok {
			continue
		}
		version, err := pythonVersionUsing(interpreter, workDir)
		versions[workDir] = PythonVersion{Version: version, Err: err}
	}
	return versions
}

// PluginProbeError returns the probe failure that fails the whole plugin: any
// failure without component metadata, none with it (each project then carries
// its own directory's failure).
func PluginProbeError(versions map[string]PythonVersion, options *ecosystems.SCAPluginOptions) error {
	if options.Global.IncludeComponentMetadata {
		return nil
	}
	for _, v := range versions {
		if v.Err != nil {
			return v.Err
		}
	}
	return nil
}

// GetPythonVersion detects the installed Python version.
func GetPythonVersion() (string, error) {
	return GetPythonVersionIn("")
}

// GetPythonVersionIn is GetPythonVersion run in dir; empty means the
// process's working directory.
func GetPythonVersionIn(dir string) (string, error) {
	return pythonVersionUsing(nil, dir)
}

// commandInterpreter is the interpreter --command names; nil when it is not set.
// A relative path is made absolute here: pip runs in the project's directory,
// but legacy resolved it from the CLI's.
func commandInterpreter(options *ecosystems.SCAPluginOptions) []string {
	interpreter := parseInterpreter(options.Python.Command, runtime.GOOS)
	if len(interpreter) > 0 && strings.ContainsAny(interpreter[0], `/\`) && !filepath.IsAbs(interpreter[0]) {
		if abs, err := filepath.Abs(interpreter[0]); err == nil {
			interpreter[0] = abs
		}
	}
	return interpreter
}

// parseInterpreter splits a --command value into the program and its arguments.
// Legacy runs it through a shell only on Windows, where `py -3` is two words;
// elsewhere the whole value is the program, so a path may contain spaces.
func parseInterpreter(command, goos string) []string {
	if command == "" {
		return nil
	}
	if goos == "windows" {
		return splitQuoted(command)
	}
	return []string{command}
}

// splitQuoted splits on whitespace outside double quotes, which it drops.
func splitQuoted(s string) []string {
	var words []string
	var word strings.Builder
	inWord, quoted := false, false
	for _, r := range s {
		switch {
		case r == '"':
			quoted, inWord = !quoted, true
		case !quoted && (r == ' ' || r == '\t'):
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words
}

// pythonVersionUsing probes interpreter. With none given it tries python3,
// then python. A named interpreter is never replaced by another one.
func pythonVersionUsing(interpreter []string, dir string) (string, error) {
	if len(interpreter) > 0 {
		version, err := execPythonVersion(interpreter, dir)
		if err != nil {
			return "", snyk_ecosystems.NewInstallationFailureError(
				fmt.Sprintf("Could not run the Python interpreter %q given by --command.", strings.Join(interpreter, " ")),
				snyk_errors.WithCause(err),
			)
		}
		return version, nil
	}

	// Try python3 first (more common on Unix systems)
	if version, err := execPythonVersion([]string{"python3"}, dir); err == nil {
		return version, nil
	}

	// Fall back to python (Windows or systems with python pointing to Python 3)
	if version, err := execPythonVersion([]string{"python"}, dir); err == nil {
		return version, nil
	}

	// Python not found in PATH
	return "", snyk_ecosystems.NewInstallationFailureError(
		"Python is not installed or not found in PATH. Please install Python 3 and ensure it is available in your system PATH.",
	)
}

// execPythonVersion executes python --version and parses the output.
// An empty dir runs it in the process's working directory.
func execPythonVersion(pythonCmd []string, dir string) (string, error) {
	args := slices.Concat(pythonCmd[1:], []string{"--version"})
	cmd := exec.Command(pythonCmd[0], args...) //nolint:gosec,noctx // The interpreter is the user's own --command; no context here
	cmd.Dir = dir
	env, err := childenv.Environ(cmd.Dir)
	if err != nil {
		return "", fmt.Errorf("prepare %s --version: %w", pythonCmd[0], err)
	}
	cmd.Env = env
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to execute %s --version: %w", pythonCmd[0], err)
	}

	// Parse "Python 3.11.5" -> "3.11.5"
	versionStr := strings.TrimSpace(string(output))
	versionStr = strings.TrimPrefix(versionStr, "Python ")

	return versionStr, nil
}

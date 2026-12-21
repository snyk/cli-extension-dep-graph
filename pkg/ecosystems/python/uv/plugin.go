package uv

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/snyk/dep-graph/go/pkg/depgraph"

	clierrors "github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/opensource/ecosystems"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/conversion"
	scaecosystems "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/discovery"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	resolvermeta "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/metadata"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
)

const PluginName = "uv"

// logFieldLockFile is the logger key for the lockfile a message is about.
// The literal is used from more than one file. goconst reports a single
// occurrence, so a nolint on one call does not cover the others.
const logFieldLockFile = "lockFile"

type Plugin struct {
	client          Client
	converter       conversion.SBOMConverter
	remoteRepoURL   string
	versionObserver func(version string)
}

// Option configures optional Plugin settings.
type Option func(*Plugin)

// WithVersionObserver is called once per scan with the uv version, when known.
func WithVersionObserver(observe func(version string)) Option {
	return func(p *Plugin) {
		p.versionObserver = observe
	}
}

func NewPlugin(client Client, converter conversion.SBOMConverter, remoteRepoURL string, opts ...Option) Plugin {
	p := Plugin{
		client:        client,
		converter:     converter,
		remoteRepoURL: remoteRepoURL,
	}
	for _, opt := range opts {
		opt(&p)
	}
	return p
}

func (p Plugin) GetName() string {
	return PluginName
}

// DetectionGlobs implements ecosystems.SCAPlugin.
func (p Plugin) DetectionGlobs() []string {
	return []string{LockFileName}
}

// InputGlobs implements ecosystems.SCAPlugin. A locked export reads the lockfile
// and the pyproject.toml of the project and of each workspace member. uv.toml
// holds project settings.
func (p Plugin) InputGlobs() []string {
	return []string{LockFileName, PyprojectTomlFileName, "uv.toml"}
}

func (p Plugin) BuildDepGraphsFromDir(
	ctx context.Context,
	log logger.Logger,
	inputDir string,
	options *scaecosystems.SCAPluginOptions,
	onGraph scaecosystems.OnGraphFunc,
) error {
	var targetFile string
	if options.Global.TargetFile != nil {
		targetFile = *options.Global.TargetFile
	}

	if targetFile != "" && filepath.Base(targetFile) != LockFileName {
		log.Info(ctx, "Skipping processing uv plugin", logger.Attr("targetFile", targetFile), logger.Attr("reason", "not a 'uv.lock' file"))
		return nil
	}

	files, err := p.discoverLockFiles(ctx, log, inputDir, targetFile, options)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}

	scan := p.newScan(ctx, log, options)

	for _, file := range files {
		lockFilePath := file.RelPath // e.g., "uv.lock" or "project1/uv.lock"
		lockFileDir := filepath.Dir(lockFilePath)
		log.Info(ctx, "Building dependency graph", logger.Attr(logFieldLockFile, lockFilePath))

		sbom, err := p.client.ExportSBOM(filepath.Dir(file.Path), options)
		if err != nil {
			log.Error(ctx, "Failed to build dependency graph", logger.Attr(logFieldLockFile, lockFilePath), logger.Err(err))
			wrappedErr := fmt.Errorf("failed to build dependency graph for %s: %w", lockFilePath, err)

			// A failed export, often an old uv, is where the version matters most.
			if emitErr := onGraph(errorResult(lockFilePath, wrappedErr, scan.versionBuildInfo, claimedFiles(lockFileDir, nil))); emitErr != nil {
				return emitErr
			}
			continue
		}
		emitted, err := p.buildResults(ctx, sbom, lockFilePath, lockFileDir, scan, options, log, onGraph)
		if err != nil {
			return err
		}

		if (!options.Global.AllProjects || selectedWorkspacePackage(options) != "") && emitted > 0 {
			// We don't want more than one project (a selected workspace package is a single project too).
			break
		}
	}

	return nil
}

// buildResults parses + converts the SBOM and emits one result per
// dep-graph via onGraph. Returns the number emitted so the caller can
// decide whether to break out of the !AllProjects single-project loop.
func (p Plugin) buildResults(
	ctx context.Context,
	sbom Sbom,
	lockFilePath string,
	lockFileDir string,
	scan scanState,
	options *scaecosystems.SCAPluginOptions,
	log logger.Logger,
	onGraph scaecosystems.OnGraphFunc,
) (int, error) {
	parsedSbom, err := parseAndValidateSBOM(sbom)
	if err != nil {
		wrappedErr := fmt.Errorf("failed to parse and validate sbom for %s: %w", lockFilePath, err)
		return 1, onGraph(errorResult(lockFilePath, wrappedErr, scan.versionBuildInfo, claimedFiles(lockFileDir, nil)))
	}

	workspaceMember := selectedWorkspacePackage(options)
	workspacePackages := extractWorkspacePackages(parsedSbom)

	if !options.Global.AllProjects && !options.Global.ForceIncludeWorkspacePackages &&
		workspaceMember == "" && !hasProjectRoot(parsedSbom) {
		log.Info(ctx, "No root project found in SBOM", logger.Attr(logFieldLockFile, lockFilePath))
		noRootErr := ecosystems.NewUvNoProjectRootError(
			"Found uv workspace with no root project. To scan all workspace members use the --all-projects flag.",
		)
		return 1, onGraph(errorResult(lockFilePath, noRootErr, scan.versionBuildInfo, claimedFiles(lockFileDir, workspacePackages)))
	}

	metadata := extractMetadata(parsedSbom)

	// The converter sends the export to the Snyk API; the labels below
	// sanitize their own URLs, from the export as uv wrote it.
	redacted, err := redactExportURLs(sbom)
	if err != nil {
		return 0, fmt.Errorf("failed to redact sbom URLs for %s: %w", lockFilePath, err)
	}

	depGraphs, err := p.convertWithFallback(ctx, redacted, metadata, options.Global.ForceSingleGraph, log)
	if err != nil {
		wrappedErr := fmt.Errorf("failed to convert sbom to dep-graphs for %s: %w", lockFilePath, err)
		if ctx.Err() != nil {
			return 0, wrappedErr
		}
		return 1, onGraph(errorResult(lockFilePath, wrappedErr, scan.versionBuildInfo, claimedFiles(lockFileDir, workspacePackages)))
	}

	if workspaceMember != "" {
		depGraphs = filterDepGraphsByName(depGraphs, workspaceMember)
		if len(depGraphs) == 0 {
			log.Info(ctx, "Workspace package not found", logger.Attr("workspacePackage", workspaceMember), logger.Attr(logFieldLockFile, lockFilePath))
			return 1, onGraph(workspacePackageNotFoundResult(
				workspaceMember, lockFilePath, scan.versionBuildInfo, claimedFiles(lockFileDir, workspacePackages),
			))
		}
	}

	if scan.componentMetadata {
		labelComponents(ctx, log, sbom, depGraphs, lockFilePath)
	}

	emitted := 0
	for _, depGraph := range depGraphs {
		workspacePackage := findWorkspacePackage(depGraph, workspacePackages)
		result := buildSCAResult(depGraph, lockFileDir, workspacePackage, scan.versionBuildInfo)
		if workspaceMember != "" {
			// Only one member is reported; the rest of the workspace is still uv's to claim.
			result.ProcessedFiles = unionFiles(result.ProcessedFiles, claimedFiles(lockFileDir, workspacePackages))
		}
		if emitErr := onGraph(result); emitErr != nil {
			return emitted, emitErr
		}
		emitted++
	}

	return emitted, nil
}

// buildSCAResult constructs the SCAResult for a single dep-graph, deriving the
// manifest path and processed files from the (optional) workspace package.
func buildSCAResult(
	depGraph *depgraph.DepGraph,
	lockFileDir string,
	workspacePackage *WorkspacePackage,
	versionBuildInfo map[string]string,
) scaecosystems.SCAResult {
	var manifestFile string
	switch {
	case workspacePackage != nil:
		manifestFile = filepath.Join(lockFileDir, workspacePackage.Path, PyprojectTomlFileName)
	case lockFileDir == ".":
		manifestFile = PyprojectTomlFileName
	default:
		manifestFile = filepath.Join(lockFileDir, PyprojectTomlFileName)
	}

	packagePath := lockFileDir
	if workspacePackage != nil {
		packagePath = filepath.Join(packagePath, workspacePackage.Path)
	}
	processedFiles := make([]string, 0, 3)
	for _, name := range []string{LockFileName, PyprojectTomlFileName, RequirementsTxtFileName} {
		processedFiles = append(processedFiles, filepath.Join(packagePath, name))
	}

	var rootName string
	if rootPkg := depGraph.GetRootPkg(); rootPkg != nil {
		rootName = rootPkg.Info.Name
	}

	return scaecosystems.SCAResult{
		DepGraph: depGraph,
		ProjectDescriptor: identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				ProjectType:       "uv",
				TargetFile:        &manifestFile,
				RootComponentName: rootName,
			},
		},
		ResolverMetadata: &scaecosystems.ResolverMetadata{
			PluginName:           PluginName,
			NormalisedTargetFile: manifestFile,
			// A copy per result, so that no consumer can change another's.
			VersionBuildInfo: maps.Clone(versionBuildInfo),
		},
		ProcessedFiles: processedFiles,
	}
}

// scanState holds what is read once per scan and shared by every lockfile in
// it.
type scanState struct {
	versionBuildInfo map[string]string
	// componentMetadata is set when packages are to be labeled with their
	// artifact's hashes and URL.
	componentMetadata bool
}

// newScan asks the client for the uv version once per scan. A version that
// cannot be read is logged and left out: it is diagnostic data and must not
// fail a scan that would otherwise succeed.
func (p Plugin) newScan(ctx context.Context, log logger.Logger, options *scaecosystems.SCAPluginOptions) scanState {
	scan := scanState{versionBuildInfo: map[string]string{}}
	version, err := p.client.Version()
	if err != nil {
		log.Debug(ctx, "Could not read the uv version for resolver metadata", logger.Err(err))
		version = ""
	} else if version != "" {
		scan.versionBuildInfo[resolvermeta.UvVersion] = version
		if p.versionObserver != nil {
			p.versionObserver(version)
		}
	}

	if options.Global.IncludeComponentMetadata {
		scan.componentMetadata = supportsComponentMetadata(version)
		if !scan.componentMetadata {
			if version == "" {
				log.Info(ctx, "Could not read the uv version; no component hashes emitted")
			} else {
				log.Info(ctx, "Leaving uv packages without component metadata: uv exports artifact hashes from "+
					formatVersion(minComponentMetadataVersion), logger.Attr("uvVersion", version))
			}
		}
	}
	return scan
}

// sbomMetadata is the minimal metadata needed to construct an empty dep-graph
// fallback when an SBOM yields no dep-graphs from conversion.
type sbomMetadata struct {
	PackageManager string
	Name           string
	Version        string
}

// convertWithFallback runs the SBOMConverter and falls back to an empty
// dep-graph built from the SBOM root metadata if the converter returns no
// dep-graphs (e.g. a uv workspace with no dependencies).
func (p Plugin) convertWithFallback(
	ctx context.Context,
	sbom Sbom,
	metadata *sbomMetadata,
	forceSingleGraph bool,
	log logger.Logger,
) ([]*depgraph.DepGraph, error) {
	depGraphs, warnings, err := p.converter.ConvertSBOM(
		ctx,
		bytes.NewReader(sbom),
		conversion.ConvertSBOMOptions{
			RemoteRepoURL:    p.remoteRepoURL,
			ForceSingleGraph: forceSingleGraph,
		},
	)
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by caller
	}
	log.Info(ctx, "Successfully converted SBOM", logger.Attr("warnings", len(warnings)))

	if len(depGraphs) == 0 {
		emptyDG, err := buildEmptyDepGraph(metadata)
		if err != nil {
			return nil, fmt.Errorf("failed to create empty depgraph: %w", err)
		}
		depGraphs = append(depGraphs, emptyDG)
	}
	return depGraphs, nil
}

// buildEmptyDepGraph creates a dep-graph with just a root package, used as a
// fallback when the SBOM has no dependencies (e.g. a workspace with no deps).
func buildEmptyDepGraph(metadata *sbomMetadata) (*depgraph.DepGraph, error) {
	if metadata.PackageManager == "" {
		return nil, fmt.Errorf("found empty PackageManager on metadata")
	}
	if metadata.Name == "" {
		return nil, fmt.Errorf("found empty Name on metadata")
	}
	builder, err := depgraph.NewBuilder(
		&depgraph.PkgManager{Name: metadata.PackageManager},
		&depgraph.PkgInfo{Name: metadata.Name, Version: metadata.Version},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to build depgraph: %w", err)
	}
	return builder.Build(), nil
}

// selectedWorkspacePackage returns the requested workspace member name, or "" if none.
func selectedWorkspacePackage(options *scaecosystems.SCAPluginOptions) string {
	if options.Global.WorkspacePackage != nil {
		return *options.Global.WorkspacePackage
	}
	return ""
}

// filterDepGraphsByName keeps only the dep-graphs whose root package matches name.
func filterDepGraphsByName(depGraphs []*depgraph.DepGraph, name string) []*depgraph.DepGraph {
	var filtered []*depgraph.DepGraph
	for _, dg := range depGraphs {
		if rootPkg := dg.GetRootPkg(); rootPkg != nil && rootPkg.Info.Name == name {
			filtered = append(filtered, dg)
		}
	}
	return filtered
}

// workspacePackageNotFoundResult builds a single errored result for a requested
// workspace member that is not present in the exported workspace.
func workspacePackageNotFoundResult(pkg, lockFilePath string, versionBuildInfo map[string]string, processedFiles []string) scaecosystems.SCAResult {
	return errorResult(
		lockFilePath,
		clierrors.NewGeneralSCAFailureError(fmt.Sprintf("Workspace package '%s' not found.", pkg)),
		versionBuildInfo,
		processedFiles,
	)
}

// errorResult reports a failed lockfile. processedFiles keeps later plugins
// from scanning the same project again.
func errorResult(lockFilePath string, err error, versionBuildInfo map[string]string, processedFiles []string) scaecosystems.SCAResult {
	return scaecosystems.SCAResult{
		ProjectDescriptor: identity.ProjectDescriptor{
			Identity: identity.ProjectIdentity{
				ProjectType: "uv",
				TargetFile:  &lockFilePath,
			},
		},
		ResolverMetadata: &scaecosystems.ResolverMetadata{
			PluginName:           PluginName,
			NormalisedTargetFile: lockFilePath,
			VersionBuildInfo:     maps.Clone(versionBuildInfo),
		},
		ProcessedFiles: processedFiles,
		Error:          err,
	}
}

// claimedFiles lists the files uv owns for the project in lockFileDir and for
// each workspace member, the same set a successful result claims.
func claimedFiles(lockFileDir string, members []WorkspacePackage) []string {
	dirs := make([]string, 0, 1+len(members))
	dirs = append(dirs, lockFileDir)
	for _, m := range members {
		dirs = append(dirs, filepath.Join(lockFileDir, m.Path))
	}
	files := make([]string, 0, 3*len(dirs))
	for _, dir := range dirs {
		for _, name := range []string{LockFileName, PyprojectTomlFileName, RequirementsTxtFileName} {
			files = append(files, filepath.Join(dir, name))
		}
	}
	return unionFiles(files, nil)
}

// unionFiles returns a then b without duplicates, keeping first-seen order.
func unionFiles(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, f := range append(append([]string{}, a...), b...) {
		if _, ok := seen[f]; ok {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

// Returns nil if the package was not found.
func findWorkspacePackage(depGraph *depgraph.DepGraph, workspacePackages []WorkspacePackage) *WorkspacePackage {
	root := depGraph.GetRootPkg()

	for i := range workspacePackages {
		wp := &workspacePackages[i]
		if wp.Name == root.Info.Name {
			return wp
		}
	}
	return nil
}

func (p Plugin) discoverLockFiles(
	ctx context.Context,
	log logger.Logger,
	dir string,
	targetFile string,
	options *scaecosystems.SCAPluginOptions,
) ([]discovery.FindResult, error) {
	var findOpts []discovery.FindOption

	switch {
	case options.Global.AllProjects && selectedWorkspacePackage(options) == "":
		findOpts = []discovery.FindOption{
			discovery.WithInclude(LockFileName),
			discovery.WithCommonExcludes(),
			discovery.WithMaxDepth(options.Global.DetectionDepth),
		}
		if len(options.Global.Exclude) > 0 {
			findOpts = append(findOpts, discovery.WithExcludes(options.Global.Exclude...))
		}
		if len(options.Global.ExcludePaths) > 0 {
			findOpts = append(findOpts, discovery.WithExcludes(options.Global.ExcludePaths...))
		}
	default:
		if targetFile != "" {
			findOpts = append(findOpts, discovery.WithTargetFile(targetFile))
		} else {
			rootLockPath := filepath.Join(dir, LockFileName)
			// Default to root uv.lock file if it exists
			if fileExists(rootLockPath) {
				findRes := []discovery.FindResult{{
					Path:    rootLockPath,
					RelPath: LockFileName,
				}}
				return findRes, nil
			}

			// No root uv.lock file and no targetFile specified - return empty slice
			return []discovery.FindResult{}, nil
		}
	}

	files, err := discovery.FindFiles(ctx, log, dir, findOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to find uv lockfile(s): %w", err)
	}
	return files, nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !info.IsDir()
}

var _ scaecosystems.SCAPlugin = (*Plugin)(nil)

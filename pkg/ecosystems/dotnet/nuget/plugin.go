package nuget

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	snykecosystems "github.com/snyk/error-catalog-golang-public/opensource/ecosystems"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/discovery"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/identity"
)

const (
	// PluginName is "dotnet" to match the in-cluster resolver ecosystem key,
	// while the dep graphs report the "nuget" package manager (see pkgManager).
	PluginName = "dotnet"

	logFieldTargetFile      = "targetFile"
	logFieldTargetFramework = "targetFramework"
	logFieldTargetsKey      = "targetsKey"
	logFieldPackagesFolder  = "packagesFolder"
	logFieldProjectPath     = "projectPath"
	logFieldRootName        = "rootName"

	// Reported when a solution is handed back to the legacy resolver. Asserted on
	// in tests, so they stay tied to what a user would see in a debug log.
	msgSolutionUnreadable   = "Leaving this solution to the legacy resolver: it could not be read"
	msgSolutionUnrestored   = "Leaving this solution to the legacy resolver: a project in it has no assets file"
	msgSolutionUnresolvable = "Leaving this solution to the legacy resolver: a project in it could not be resolved"
	msgSolutionEscapesScan  = "Leaving this solution to the legacy resolver: it references a project outside the scanned directory"
	msgSolutionHoldsNothing = "Solution holds no projects"
)

// Plugin implements ecosystems.SCAPlugin for .NET projects. It never runs
// `dotnet` or `nuget`: everything it needs is already on disk.
//
// Two kinds of project, resolved differently. SDK-style (PackageReference)
// projects come from the project.assets.json that `dotnet restore` leaves
// behind, which holds a fully resolved dependency set. packages.config and
// project.json projects hold no such thing, so they are resolved from the
// manifest plus the packages folder `nuget restore` populates beside it.
//
// A manifest it cannot resolve in full is left alone entirely — no result, no
// claimed file — so the legacy resolver still sees the project and behaves
// exactly as it does today. Reporting a partial result would be worse than
// reporting none: the file would be claimed, and the packages we failed to find
// would go unreported rather than being found by the resolver that follows.
type Plugin struct{}

// Compile-time check that Plugin implements the SCAPlugin interface.
var _ ecosystems.SCAPlugin = (*Plugin)(nil)

func (p Plugin) GetName() string {
	return PluginName
}

// DetectionGlobs implements ecosystems.SCAPlugin. Project files count although
// discovery reads only restore output: a restore turns them into it.
func (p Plugin) DetectionGlobs() []string {
	globs := make([]string, 0, len(projectFileExtensions)+len(targetFileNames))
	for _, ext := range projectFileExtensions {
		globs = append(globs, "*"+ext)
	}
	return append(globs, targetFileNames...)
}

// InputGlobs implements ecosystems.SCAPlugin. These are the files a restore needs
// to produce what discovery reads.
func (p Plugin) InputGlobs() []string {
	return slices.Clone(inputFileGlobs)
}

// BuildDepGraphsFromDir discovers .NET target files under dir and emits one dep
// graph per target framework of each. Finding none is not an error: reporting
// nothing is how a plugin says "not my project".
func (p Plugin) BuildDepGraphsFromDir(
	ctx context.Context,
	log logger.Logger,
	dir string,
	options *ecosystems.SCAPluginOptions,
	onGraph ecosystems.OnGraphFunc,
) error {
	if log == nil {
		log = logger.Nop()
	}
	if options == nil {
		options = ecosystems.NewPluginOptions()
	}

	files, fromSolution, err := p.discoverTargetFiles(ctx, log, dir, options)
	if err != nil {
		return err
	}

	if len(files) == 0 {
		log.Debug(ctx, "No .NET target files found", logger.Attr("dir", dir))
		return nil
	}

	log.Debug(ctx, "Discovered .NET target files", logger.Attr("count", len(files)))

	// Trimmed here rather than at either wiring path, so both the CLI flag and
	// a raw --dotnet-target-framework get the same treatment: a moniker read
	// from a CI variable routinely arrives with a trailing newline, and
	// comparing that against what a project declares would match nothing and
	// fail the scan with a message whose two monikers look identical.
	// Whitespace alone is no request at all, which active() then reports.
	filter := &targetFrameworkFilter{requested: strings.TrimSpace(options.Dotnet.TargetFramework)}

	naming := newProjectNaming(dir, options)

	var labeler *componentLabeler
	if options.Global.IncludeComponentMetadata {
		labeler = newComponentLabeler(log)
	}

	if fromSolution {
		return p.emitSolutionResults(ctx, log, files, options, naming, filter, labeler, onGraph)
	}

	for _, file := range files {
		if err := p.emitResults(ctx, log, file, options, naming, filter, labeler, onGraph); err != nil {
			return err
		}
	}

	// A filter that matched nothing anywhere is a mistake in the flag rather
	// than a property of the repo, and saying so is the only way the user finds
	// out: every project it turned away reported nothing. Failing here is
	// deliberate — a scan that quietly tested no projects at all is worse than
	// one that stops.
	return filter.reportIfNothingMatched(ctx, log, p, onGraph)
}

// targetFrameworkFilter applies --dotnet-target-framework across one run. It
// remembers what it turned away so that a filter matching nothing can name the
// frameworks the scan did find.
type targetFrameworkFilter struct {
	requested string
	matched   int
	declined  []scannedProject
	found     []string
}

// scannedProject is what a result for one project is attributed to: the file it
// is reported under, the files it claims, and the name it carries. The filter
// keeps this for a project it turned away, so that project is claimed exactly as
// it would have been had it been resolved — a claim only excludes the path it
// names, so claiming less here would let the legacy resolver report a project
// this scan deliberately left out.
type scannedProject struct {
	targetFile string
	claimed    []string
	rootName   string
}

// active reports whether a target framework was requested at all.
func (f *targetFrameworkFilter) active() bool { return f.requested != "" }

// keep reports whether a project declaring these frameworks is in scope,
// returning the one to resolve. Frameworks are the project's own, in the
// spelling it declared them.
func (f *targetFrameworkFilter) keep(project scannedProject, frameworks []string) (string, bool) {
	selected, ok := selectTargetFramework(frameworks, f.requested)
	if !ok {
		f.declined = append(f.declined, project)

		for _, framework := range frameworks {
			if !slices.Contains(f.found, framework) {
				f.found = append(f.found, framework)
			}
		}

		return "", false
	}

	f.matched++

	return selected, true
}

// reportIfNothingMatched emits one error result when the filter turned away
// every project it saw and kept none. Attributed to the first project it
// declined: there is no single file at fault, and the message names the whole
// scan rather than that project.
func (f *targetFrameworkFilter) reportIfNothingMatched(
	ctx context.Context,
	log logger.Logger,
	p Plugin,
	onGraph ecosystems.OnGraphFunc,
) error {
	if !f.active() || f.matched > 0 || len(f.declined) == 0 {
		return nil
	}

	log.Debug(ctx, "No .NET project declares the requested target framework",
		logger.Attr(logFieldTargetFramework, f.requested),
		logger.Attr("declinedProjects", len(f.declined)),
	)

	attributed := f.declined[0]

	err := snykecosystems.NewUnsupportedTargetFrameworkError(fmt.Sprintf(
		"No .NET project matched target framework %s. The %d .NET project(s) found declare: %s.",
		f.requested, len(f.declined), strings.Join(f.found, ", ")))

	return onGraph(p.errResult(attributed.targetFile, attributed.claimed, attributed.rootName, f.requested, err))
}

// emitSolutionResults resolves every project a solution holds, emitting nothing
// unless all of them produced a result.
//
// The all-or-nothing rule cannot be enforced when the target files are chosen:
// an assets file that exists can still turn out to be unreadable, or to declare
// no framework we can resolve, and `emitResults` reports nothing for it. Emitting
// the projects that did work would leave the rest reported by *nobody* — the
// workflow stops after the first resolver that reports anything unless
// --all-projects is set, so the legacy resolver would never see them. Buffering
// until the last project is in is what keeps "claims all of it or none of it"
// true rather than merely intended.
func (p Plugin) emitSolutionResults(
	ctx context.Context,
	log logger.Logger,
	files []discovery.FindResult,
	options *ecosystems.SCAPluginOptions,
	naming projectNaming,
	filter *targetFrameworkFilter,
	labeler *componentLabeler,
	onGraph ecosystems.OnGraphFunc,
) error {
	buffered := make([]ecosystems.SCAResult, 0, len(files))

	for _, file := range files {
		before := len(buffered)

		err := p.emitResults(ctx, log, file, options, naming, filter, labeler, func(result ecosystems.SCAResult) error {
			buffered = append(buffered, result)
			return nil
		})
		if err != nil {
			return err
		}

		if len(buffered) == before {
			log.Debug(ctx, msgSolutionUnresolvable,
				logger.Attr(logFieldTargetFile, file.RelPath))

			return nil
		}
	}

	for i := range buffered {
		if err := onGraph(buffered[i]); err != nil {
			return err
		}
	}

	// Only once the solution is ours: a solution left to the legacy resolver
	// above reported nothing, so there is no scan of ours to call mistaken.
	return filter.reportIfNothingMatched(ctx, log, p, onGraph)
}

// emitResults resolves one target file, dispatching on which manifest it is.
func (p Plugin) emitResults(
	ctx context.Context,
	log logger.Logger,
	file discovery.FindResult,
	options *ecosystems.SCAPluginOptions,
	naming projectNaming,
	filter *targetFrameworkFilter,
	labeler *componentLabeler,
	onGraph ecosystems.OnGraphFunc,
) error {
	if filepath.Base(file.Path) == projectAssetsFile {
		return p.emitAssetsResults(ctx, log, file, options, naming, filter, labeler, onGraph)
	}

	return p.emitFrameworkResult(ctx, log, file, options, naming, filter, labeler, onGraph)
}

// projectNaming decides the root name and target file a project is reported
// under. The two are a project's identity, so they must stay what the resolver
// being replaced reported, or every project it created gets a duplicate. Which
// resolver that is depends on the caller.
type projectNaming struct {
	cli bool
	// cliRootName is the name the legacy CLI gave every project it found: the
	// scan root's base name, taken from the path as given rather than resolved,
	// so a scan of "." is named ".". Empty for the filesystem root.
	cliRootName string
	// cliTargetFile is --file exactly as given, which the legacy CLI reported
	// unnormalized.
	cliTargetFile string
	// prefix is --project-name-prefix. Empty leaves names unchanged. It is
	// stored even when CLI identity is off: SCM mode derives a different name,
	// but the prefix still applies to that name when the caller set one.
	prefix string
}

// cliLastResortRootName is snyk-nuget-plugin's name for a project when neither
// the scan root nor the manifest's directory has one.
const cliLastResortRootName = "root"

func newProjectNaming(dir string, options *ecosystems.SCAPluginOptions) projectNaming {
	// The prefix is independent of which identity convention is in use. SCM
	// imports leave it empty, so their names stay the directory names they
	// already monitor.
	naming := projectNaming{prefix: options.Dotnet.ProjectNamePrefix}
	if !options.Dotnet.CLIProjectIdentity {
		return naming
	}

	naming.cli = true
	if base := filepath.Base(dir); base != string(filepath.Separator) {
		naming.cliRootName = base
	}
	if options.Global.TargetFile != nil {
		naming.cliTargetFile = *options.Global.TargetFile
	}

	return naming
}

// rootName names a project. A name the manifest recorded wins over any derived
// from the scan, and is not prefixed: --assets-project-name and project.json
// restore.projectName are already the project's own name. A derived name is
// prefixed the way snyk-nuget-plugin v4.7.0 getRootName does, by concatenation
// alone.
func (n projectNaming) rootName(file discovery.FindResult, recorded string) string {
	if recorded != "" {
		return recorded
	}

	return n.prefix + n.derivedName(file)
}

// derivedName is the project name before --project-name-prefix.
//
// CLI mode uses the scan root's base name, then the manifest's directory
// (stepping over obj/), then "root" — snyk-nuget-plugin's getRootName. SCM
// mode uses the manifest's directory, which is what imports already monitor.
//
// filepath.Base of the filesystem root is the separator itself. Node's
// path.basename("/") is empty, and getRootName turns that into "root". CLI
// mode does the same. SCM mode keeps the separator when no prefix is set,
// because a project already monitored as "/" must not be duplicated. A prefix
// starts a new name, so it is applied to "root" rather than to the separator.
func (n projectNaming) derivedName(file discovery.FindResult) string {
	if n.cliRootName != "" {
		return n.cliRootName
	}

	name := rootComponentName(file)
	if name == string(filepath.Separator) && (n.cli || n.prefix != "") {
		return cliLastResortRootName
	}

	return name
}

// reportedFile is the target file a project is reported under. The legacy CLI
// reported the manifest it read. The default is the project file beside it, or
// the manifest when there is none.
func (n projectNaming) reportedFile(manifest, projectFile string) string {
	switch {
	case n.cliTargetFile != "":
		return n.cliTargetFile
	case n.cli || projectFile == "":
		return manifest
	default:
		return projectFile
	}
}

// emitAssetsResults resolves an SDK-style project and emits a result per target
// framework it reports on — every framework the project declares, or the single
// one --dotnet-target-framework asked for. The results share a root name and
// target file, differing only in target runtime — which is how
// snyk-nuget-plugin distinguishes them.
//
// A framework that cannot be resolved is reported as a failure against its own
// runtime: the framework is named in the file, so the result is still
// identifiable. An assets file that cannot be read or parsed at all is logged
// and skipped, claiming nothing, so the legacy resolver still sees the project.
func (p Plugin) emitAssetsResults(
	ctx context.Context,
	log logger.Logger,
	file discovery.FindResult,
	options *ecosystems.SCAPluginOptions,
	naming projectNaming,
	filter *targetFrameworkFilter,
	labeler *componentLabeler,
	onGraph ecosystems.OnGraphFunc,
) error {
	targetFile := file.RelPath

	// The assets file is what the dependencies are read from, and what messages
	// about them name, but it is restore output under obj/ rather than the
	// project itself. By default an SDK-style project is reported under its
	// project file; the legacy CLI reported it under the assets file. See
	// projectNaming.
	projectFile := projectFileOf(file)
	reported := naming.reportedFile(targetFile, projectFile)
	claimed := claimedFiles(projectFile, targetFile)

	assets, err := readProjectAssets(file.Path, targetFile)
	if err != nil {
		log.Error(ctx, "Leaving this .NET project to the legacy resolver: its assets file could not be used",
			logger.Attr(logFieldTargetFile, targetFile), logger.Err(err))

		return nil
	}

	var recordedName string
	if options.Dotnet.AssetsProjectName {
		recordedName = assets.Project.Restore.ProjectName
	}

	rootName := naming.rootName(file, recordedName)
	if options.Dotnet.AssetsProjectName && recordedName == "" {
		// Silently keeping the derived name would look like the flag did
		// nothing.
		log.Debug(ctx, "The restore recorded no project name, so the .NET project keeps its directory-derived name",
			logger.Attr(logFieldTargetFile, targetFile), logger.Attr(logFieldRootName, rootName))
	}

	frameworks := assets.targetFrameworks()

	if filter.active() {
		project := scannedProject{targetFile: reported, claimed: claimed, rootName: rootName}

		selected, ok := filter.keep(project, frameworks)
		if !ok {
			// Out of scope rather than broken, so nothing is reported for it —
			// a project that targets something else is not a failure. The file
			// is still claimed, so the legacy resolver cannot answer with a
			// framework this scan excluded, and the exclude set stays the same
			// whether or not the flag was passed.
			log.Debug(ctx, "Leaving out a .NET project that does not declare the requested target framework",
				logger.Attr(logFieldTargetFile, targetFile),
				logger.Attr(logFieldTargetFramework, filter.requested),
			)

			return onGraph(p.claimOnlyResult(project))
		}

		frameworks = []string{selected}
	}

	for _, framework := range frameworks {
		targetsKey := assets.matchTargetsKey(framework)
		if targetsKey == "" {
			// Guessing a sibling's packages would report the wrong dependencies
			// under this framework's name.
			err := snykecosystems.NewUnsupportedTargetFrameworkError(
				fmt.Sprintf("No resolved packages for target framework %s in %s.", framework, targetFile),
			)

			if err := onGraph(p.errResult(reported, claimed, rootName, framework, err)); err != nil {
				return err
			}

			continue
		}

		log.Debug(ctx, "Resolving .NET target framework",
			logger.Attr(logFieldTargetFile, targetFile),
			logger.Attr(logFieldTargetFramework, framework),
			logger.Attr(logFieldTargetsKey, targetsKey),
		)

		graph, buildErr := buildDepGraph(ctx, assets, rootName, targetsKey)
		if buildErr != nil {
			if err := onGraph(p.errResult(reported, claimed, rootName, framework, buildErr)); err != nil {
				return err
			}

			continue
		}

		labeler.labelAssetsGraph(ctx, graph, assets)

		result := p.newResult(reported, claimed, rootName, framework)
		result.DepGraph = graph

		if err := onGraph(result); err != nil {
			return err
		}
	}

	return nil
}

// newResult assembles the descriptor and metadata every result carries.
// claimed stops the legacy resolver reporting the same project again — the
// workflow turns claimed files into --exclude-paths for the plugins that follow.
func (p Plugin) newResult(targetFile string, claimed []string, rootName, targetRuntime string) ecosystems.SCAResult {
	return ecosystems.SCAResult{
		ProjectDescriptor: identity.ProjectDescriptor{
			Identity: newProjectIdentity(targetFile, targetRuntime, rootName),
		},
		ResolverMetadata: &ecosystems.ResolverMetadata{
			PluginName:           PluginName,
			NormalisedTargetFile: targetFile,
		},
		ProcessedFiles: claimed,
	}
}

// errResult reports a framework the resolver could not build a graph for. The
// runtime is still set: it is what identifies the framework we failed on.
func (p Plugin) errResult(targetFile string, claimed []string, rootName, targetRuntime string, err error) ecosystems.SCAResult {
	result := p.newResult(targetFile, claimed, rootName, targetRuntime)
	result.DepGraph = nil
	result.Error = err

	return result
}

// claimOnlyResult claims a target file without reporting anything for it: the
// project was recognized and deliberately left out of scope. It carries no
// identity, because a project left out has no target runtime to be identified
// by, and none is needed — the claim is by path.
func (p Plugin) claimOnlyResult(project scannedProject) ecosystems.SCAResult {
	return ecosystems.SCAResult{
		ResolverMetadata: &ecosystems.ResolverMetadata{
			PluginName:           PluginName,
			NormalisedTargetFile: project.targetFile,
		},
		ProcessedFiles: project.claimed,
	}
}

// newProjectIdentity builds the identity for one .NET project. targetRuntime is
// a required parameter because it is part of a project's identity — it is what
// tells a multi-targeting project's graphs apart. Promoting this to
// pkg/identity is CMPA-721.
func newProjectIdentity(targetFile, targetRuntime, rootComponentName string) identity.ProjectIdentity {
	return identity.ProjectIdentity{
		ProjectType:       pkgManager,
		TargetFile:        &targetFile,
		TargetRuntime:     &targetRuntime,
		RootComponentName: rootComponentName,
	}
}

// rootComponentName names the project after the directory containing its target
// file, stepping over obj/. Derived from the absolute path so a target file in
// the scanned root still yields a real name.
func rootComponentName(file discovery.FindResult) string {
	return filepath.Base(projectDirOf(file.Path))
}

// projectDirOf returns the directory of the project path belongs to, stepping
// over obj/ (case-insensitively, as snyk-nuget-plugin does) for a restore output
// written there.
func projectDirOf(path string) string {
	dir := filepath.Dir(path)
	if strings.EqualFold(filepath.Base(dir), objDir) {
		return filepath.Dir(dir)
	}

	return dir
}

// projectFileOf returns the project file naming the project, relative to the
// scanned root, or "" when there is none beside it or the directory could not be
// read. Callers fall back to the manifest they were resolving.
func projectFileOf(file discovery.FindResult) string {
	projectFile, found, err := firstProjectFile(projectDirOf(file.Path))
	if err != nil || !found {
		return ""
	}

	return filepath.Join(projectDirOf(file.RelPath), filepath.Base(projectFile))
}

// claimedFiles are the files a result claims so the legacy resolver does not
// report the same project a second time.
//
// The project file leads: a claim only excludes the path it names, and an
// SDK-style project is reported under its project file, so claiming the assets
// file alone would exclude nothing. The manifest is claimed alongside it because
// the legacy resolver reports some projects under the manifest instead (see
// frameworkIdentityFile).
func claimedFiles(projectFile, targetFile string) []string {
	if projectFile == "" || projectFile == targetFile {
		return []string{targetFile}
	}

	return []string{projectFile, targetFile}
}

// discoverTargetFiles honors the same three request shapes as the other
// resolvers: an explicit --file, an --all-projects scan, or the scanned root.
//
// The second return value reports whether the target files came from a solution,
// which is what makes them all-or-nothing to claim.
func (p Plugin) discoverTargetFiles(
	ctx context.Context,
	log logger.Logger,
	dir string,
	options *ecosystems.SCAPluginOptions,
) ([]discovery.FindResult, bool, error) {
	var (
		files []discovery.FindResult
		err   error
	)

	switch {
	case options.Global.TargetFile != nil:
		if isSlnxFile(*options.Global.TargetFile) {
			slnxFiles, slnxErr := solutionTargetFiles(ctx, log, dir, *options.Global.TargetFile)
			return slnxFiles, true, slnxErr
		}

		if !isSupportedTargetFile(*options.Global.TargetFile) {
			return nil, false, nil
		}

		files, err = discovery.FindFiles(ctx, log, dir, discovery.WithTargetFile(*options.Global.TargetFile))

	case options.Global.AllProjects:
		// WithCommonExcludes matches the CLI's own ignoreFolders. It does not
		// prune obj/ or bin/, so obj/project.assets.json stays discoverable.
		findOpts := []discovery.FindOption{
			discovery.WithIncludes(targetFileNames...),
			discovery.WithCommonExcludes(),
			discovery.WithMaxDepth(options.Global.DetectionDepth),
		}

		if len(options.Global.Exclude) > 0 {
			findOpts = append(findOpts, discovery.WithExcludes(options.Global.Exclude...))
		}
		if len(options.Global.ExcludePaths) > 0 {
			findOpts = append(findOpts, discovery.WithExcludes(options.Global.ExcludePaths...))
		}

		files, err = discovery.FindFiles(ctx, log, dir, findOpts...)

	default:
		// Check the root directory only; return empty (not an error) when it
		// holds no .NET target file. Precedence order is already fixed.
		rootFiles, rootErr := rootTargetFiles(dir)
		return rootFiles, false, rootErr
	}

	if err != nil {
		return nil, false, fmt.Errorf("discovering .NET target files: %w", err)
	}

	// FindFiles dedupes into a map, so the slice follows map iteration.
	// A scan that matches nothing attributes its error to the first
	// project declined, and that file has to be the same on every run.
	slices.SortFunc(files, func(a, b discovery.FindResult) int {
		return strings.Compare(a.RelPath, b.RelPath)
	})

	return files, false, nil
}

// solutionTargetFiles expands a `.slnx` solution passed to --file into the
// assets file of each project it holds. A solution is a target selector rather
// than a manifest: `--file=App.slnx` means "the projects App.slnx holds", which
// is how the CLI has always treated `--file=App.sln`.
//
// Only restore output is expanded: a project is taken to be the
// obj/project.assets.json beside it. The manifests this plugin resolves without
// restore output — packages.config and project.json — are not reached through a
// solution, because a solution names projects rather than manifests and nothing
// in it says which manifest a project carries.
//
// It is all or nothing. If any project in the solution has no
// project.assets.json to read, this resolver claims none of them and the legacy
// resolver takes the whole solution — it reaches projects this path does not,
// including ones it can restore itself. Claiming only the projects we can
// resolve would silently drop the rest, because the workflow stops after the
// first resolver that reports anything unless --all-projects is set. The rest of
// that rule is enforced in emitSolutionResults, which is where an
// existing-but-unusable assets file surfaces.
//
// A solution can reference a project anywhere on disk, including outside the
// directory being scanned. Every other resolver discovers its target files by
// walking down from that directory, so a target file's path relative to it has
// always been inside it — and that relative path becomes the project's identity.
// Rather than mint a new `../`-shaped identity here, a solution that reaches
// outside the scan goes to the legacy resolver, which re-roots each project
// before any manifest plugin sees it.
func solutionTargetFiles(
	ctx context.Context,
	log logger.Logger,
	dir string,
	solutionFile string,
) ([]discovery.FindResult, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving absolute path for %s: %w", dir, err)
	}

	solutionPath := solutionFile
	if !filepath.IsAbs(solutionPath) {
		solutionPath = filepath.Join(absDir, solutionPath)
	}

	projectPaths, err := parseSlnx(solutionPath)
	if err != nil {
		log.Error(ctx, msgSolutionUnreadable,
			logger.Attr(logFieldTargetFile, solutionFile), logger.Err(err))

		return nil, nil
	}

	solutionDir := filepath.Dir(solutionPath)
	files := make([]discovery.FindResult, 0, len(projectPaths))
	// A hand-edited or badly merged solution can name the same project twice, or
	// name two projects that share a directory. Both resolve to one assets file,
	// and reporting it once per mention would submit the same project repeatedly.
	claimed := make(map[string]struct{}, len(projectPaths))

	for _, projectPath := range projectPaths {
		assetsPath := filepath.Join(
			solutionProjectDir(solutionDir, projectPath), objDir, projectAssetsFile,
		)

		if !fileExists(assetsPath) {
			log.Debug(ctx, msgSolutionUnrestored,
				logger.Attr(logFieldTargetFile, solutionFile),
				logger.Attr(logFieldProjectPath, projectPath))

			return nil, nil
		}

		relPath, relErr := filepath.Rel(absDir, assetsPath)
		if relErr != nil || escapesDir(relPath) {
			log.Debug(ctx, msgSolutionEscapesScan,
				logger.Attr(logFieldTargetFile, solutionFile),
				logger.Attr(logFieldProjectPath, projectPath))

			// Not an error to report: a project we cannot name relative to the
			// scan is one we hand to the legacy resolver, which re-roots each
			// project itself. Claiming nothing is how that handover happens.
			return nil, nil //nolint:nilerr // deliberate handover, see above
		}

		if _, seen := claimed[assetsPath]; seen {
			continue
		}
		claimed[assetsPath] = struct{}{}

		files = append(files, discovery.FindResult{Path: assetsPath, RelPath: relPath})
	}

	if len(files) == 0 {
		log.Debug(ctx, msgSolutionHoldsNothing,
			logger.Attr(logFieldTargetFile, solutionFile))
	}

	return files, nil
}

// rootTargetFiles returns the one manifest a single-project scan of dir
// resolves, or nothing when dir holds none.
//
// One, not all of them: a .NET project directory routinely holds several
// manifests — snyk/cli's own nuget-app fixture has packages.config,
// project.json and project.assets.json side by side — and the CLI reports it as
// a single project, taking the first hit in DETECTABLE_FILES order. Returning
// every match would turn one project into three, since a scan without
// --all-projects still emits every result a plugin produces.
func rootTargetFiles(dir string) ([]discovery.FindResult, error) {
	// FindResult.Path is absolute. dir is frequently "." here, and a relative
	// path would leave the project with no directory to be named after.
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving absolute path for %s: %w", dir, err)
	}

	// Failing to read the scanned root is a setup failure rather than an absent
	// project, and is reported as one.
	rootNames, err := fileNamesIn(absDir)
	if err != nil {
		return nil, err
	}

	// obj/ is optional, and anything that stops it being read — absent, or not
	// a directory at all — means only that there is no restore output there.
	// The manifests beside it are still worth reporting.
	objNames, err := fileNamesIn(filepath.Join(absDir, objDir))
	if err != nil {
		objNames = nil
	}

	for _, candidate := range rootTargetFilePrecedence {
		names := rootNames
		if candidate.subdir != "" {
			names = objNames
		}

		if !names[candidate.name] {
			continue
		}

		relPath := filepath.Join(candidate.subdir, candidate.name)

		return []discovery.FindResult{{Path: filepath.Join(absDir, relPath), RelPath: relPath}}, nil
	}

	return nil, nil
}

// fileNamesIn lists the names of the regular files directly inside dir.
//
// Names are compared as the directory reports them rather than by stat-ing a
// path, so a case-insensitive filesystem does not quietly match
// Packages.config where a case-sensitive one would not. Case-insensitive
// discovery is CMPA-715.
func fileNamesIn(dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading directory %s: %w", dir, err)
	}

	names := make(map[string]bool, len(entries))

	for _, entry := range entries {
		if !entry.IsDir() {
			names[entry.Name()] = true
		}
	}

	return names, nil
}

// escapesDir reports whether a path relative to the scanned directory points
// outside it.
func escapesDir(relPath string) bool {
	return relPath == ".." || strings.HasPrefix(relPath, ".."+string(filepath.Separator))
}

// fileExists reports whether path exists and is a regular file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// isSupportedTargetFile reports whether path's base name is one this plugin
// recognizes, matching how discovery applies its include patterns — so
// --file=obj/project.assets.json is accepted.
func isSupportedTargetFile(path string) bool {
	base := filepath.Base(path)

	for _, name := range targetFileNames {
		if base == name {
			return true
		}
	}

	return false
}

// emitFrameworkResult resolves a packages.config or project.json project and
// emits its single result.
//
// One result, not one per framework: these manifests record no per-framework
// resolution, so there is one dependency set and one runtime to report it
// under. Anything that stops the project being resolved in full leaves it to
// the legacy resolver — see the note on Plugin.
func (p Plugin) emitFrameworkResult(
	ctx context.Context,
	log logger.Logger,
	file discovery.FindResult,
	options *ecosystems.SCAPluginOptions,
	naming projectNaming,
	filter *targetFrameworkFilter,
	labeler *componentLabeler,
	onGraph ecosystems.OnGraphFunc,
) error {
	targetFile := file.RelPath

	manifest, err := readFrameworkManifest(file.Path, targetFile)
	if err != nil {
		return deferToLegacy(ctx, log, targetFile, err)
	}

	framework, ok, err := detectTargetFramework(filepath.Dir(file.Path), manifest)
	if err != nil {
		return deferToLegacy(ctx, log, targetFile, err)
	}

	// The target runtime is part of a project's identity, and nothing in these
	// manifests records the framework a package was resolved for. Guessing one
	// would misreport which .nuspec dependency groups apply.
	if !ok {
		return deferToLegacy(ctx, log, targetFile, snykecosystems.NewNoTargetFrameworksFoundError(
			fmt.Sprintf("Could not determine a target framework for %s. "+
				"It needs a .csproj alongside it naming a TargetFramework, or, for a packages.config, "+
				"targetFramework attributes on its entries.", targetFile),
		))
	}

	rootName := naming.rootName(file, manifest.rootName)

	projectFile := projectFileOf(file)
	claimed := claimedFiles(projectFile, targetFile)
	identityFile := frameworkIdentityFile(targetFile, projectFile, naming)

	// These manifests resolve one dependency set rather than one per framework,
	// but they still have exactly one — detectTargetFramework just named it —
	// so --dotnet-target-framework applies here too. Ignoring it would report a
	// .NET Framework project under a framework the user filtered out.
	if filter.active() {
		project := scannedProject{
			targetFile: identityFile,
			claimed:    claimed,
			rootName:   rootName,
		}

		if _, ok := filter.keep(project, []string{framework.original}); !ok {
			log.Debug(ctx, "Leaving out a .NET project that does not declare the requested target framework",
				logger.Attr(logFieldTargetFile, targetFile),
				logger.Attr(logFieldTargetFramework, filter.requested),
			)

			return onGraph(p.claimOnlyResult(project))
		}
	}

	packagesFolder := resolvePackagesFolder(file.Path, options.Dotnet.PackagesFolder)

	log.Debug(ctx, "Resolving .NET project",
		logger.Attr(logFieldTargetFile, targetFile),
		logger.Attr(logFieldTargetFramework, framework.original),
		logger.Attr(logFieldPackagesFolder, packagesFolder),
	)

	installed := installedPackages(ctx, log, manifest.packages, packagesFolder)

	children, err := nuspecChildren(installed, packagesFolder, framework)
	if err != nil {
		return deferToLegacy(ctx, log, targetFile, err)
	}

	rootVersion := manifest.rootVersion
	if rootVersion == "" {
		rootVersion = defaultVersion
	}

	graph, err := buildFrameworkDepGraph(ctx, rootName, rootVersion, installed, children)
	if err != nil {
		return deferToLegacy(ctx, log, targetFile, err)
	}

	// project.json restores into the v3 global packages folder, not the
	// packages folder this resolves from, so it is left unlabeled, as
	// snyk-nuget-plugin leaves it.
	if filepath.Base(file.Path) != projectJSONFile {
		labeler.labelFrameworkGraph(ctx, graph, installed, packagesFolder)
	}

	result := p.newResult(identityFile, claimed, rootName, framework.original)
	result.DepGraph = graph

	return onGraph(result)
}

// frameworkIdentityFile is the target file a packages.config or project.json
// project is reported under. By default a packages.config is reported under
// the project file beside it, and under the manifest only when there is none;
// the legacy CLI always reported the manifest. A project.json is always
// reported under the manifest.
func frameworkIdentityFile(manifest, projectFile string, naming projectNaming) string {
	if filepath.Base(manifest) != packagesConfigFile {
		projectFile = ""
	}

	return naming.reportedFile(manifest, projectFile)
}

// readFrameworkManifest reads whichever of the two older manifests this is.
// Only the three names in targetFileNames reach here, and emitResults has
// already taken project.assets.json.
func readFrameworkManifest(path, displayPath string) (*frameworkManifest, error) {
	if filepath.Base(path) == packagesConfigFile {
		return readPackagesConfig(path, displayPath)
	}

	return readProjectJSON(path, displayPath)
}

// deferToLegacy records why a project was left unresolved and reports nothing
// for it, so the workflow moves on to the legacy resolver. It never returns an
// error: one unresolvable project must not end a scan of many.
//
// A file that turned out to belong to another ecosystem is logged at debug
// rather than error. project.json is a common enough name that an Nx workspace
// has one per package, and discovery matches every one of them — reporting each
// as an error would bury the .NET projects that really did fail.
func deferToLegacy(ctx context.Context, log logger.Logger, targetFile string, err error) error {
	if errors.Is(err, errNotDotnetManifest) {
		log.Debug(ctx, "Not a .NET project",
			logger.Attr(logFieldTargetFile, targetFile), logger.Err(err))

		return nil
	}

	log.Error(ctx, "Leaving this .NET project to the legacy resolver",
		logger.Attr(logFieldTargetFile, targetFile), logger.Err(err))

	return nil
}

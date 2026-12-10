package nuget

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	snykecosystems "github.com/snyk/error-catalog-golang-public/opensource/ecosystems"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
)

// projectAssets is the subset of project.assets.json this resolver reads,
// mirroring snyk-nuget-plugin's v3 parser
// (lib/nuget-parser/parsers/dotnet-core-v3-parser.ts).
type projectAssets struct {
	// Targets maps a target framework moniker to its resolved package set, keyed
	// by "<name>/<version>": the authoritative source of versions and edges.
	//
	// Both levels preserve document order — the outer because matchTargetsKey
	// falls back to position, the inner because two keys differing only in case
	// collapse to one package and the winner must not vary between runs.
	Targets orderedMap[orderedMap[assetsTargetEntry]]

	// ProjectFileDependencyGroups maps a target framework to the project's
	// direct dependencies as constraint strings, e.g. "Newtonsoft.Json >= 13.0.3".
	ProjectFileDependencyGroups map[string][]string

	Project assetsProject

	// Logs holds the diagnostics the restore raised for this project, which is
	// where the reason a target framework came out short is recorded. NuGet
	// writes them here so an incremental restore can replay them, as far back as
	// SDK 1.1.14 — the oldest that still publishes an image to test against.
	//
	// A file without them is still read: a restore that recorded no reason
	// leaves the graph to speak for itself, as it did before this was decoded.
	Logs []assetsLog

	// PackageFolders lists the global packages folder and any fallback folders
	// the restore read from, in the order NuGet searches them. Only read for
	// --include-component-metadata, to find each package's .nupkg.
	PackageFolders orderedMap[json.RawMessage]

	// Libraries is read only for --include-component-metadata, for each
	// entry's type: a project reference has no .nupkg to describe.
	Libraries map[string]assetsLibrary

	// projectPresent records whether the `project` field existed at all, so a
	// missing one is reported differently from one that is merely empty.
	projectPresent bool
}

// assetsLog is one diagnostic the restore raised.
type assetsLog struct {
	Code    string `json:"code"`
	Level   string `json:"level"`
	Message string `json:"message"`
	// LibraryID is the package the diagnostic is about, absent when it is about
	// the project as a whole.
	LibraryID string `json:"libraryId"`
	// TargetGraphs are the `targets` keys the diagnostic applies to, absent when
	// it applies to every one of them. A multi-targeting project can fail on one
	// framework and resolve on another.
	TargetGraphs []string `json:"targetGraphs"`
}

// failedRestore reports whether the diagnostic is one that failed the restore.
func (l *assetsLog) failedRestore() bool { return l.Level == assetsLogLevelError }

// appliesTo reports whether the diagnostic covers targetsKey.
func (l *assetsLog) appliesTo(targetsKey string) bool {
	return len(l.TargetGraphs) == 0 || slices.Contains(l.TargetGraphs, targetsKey)
}

// assetsLogLevelError is the level NuGet gives a diagnostic that failed the
// restore. Warnings share the array.
const assetsLogLevelError = "Error"

// assetsLibrary is one `libraries` entry: "package" for a restored package,
// "project" for a project reference.
// assetsLibrary is one libraries entry. Its sha512 is not read: it is the
// package's content hash, which differs from the .nupkg's for a signed package.
type assetsLibrary struct {
	Type string `json:"type"`
}

// assetsTargetEntry is one resolved package within a target framework.
//
// Dependencies holds minimum constraints, not resolved versions (see
// resolvePackages), and its order decides sibling walk order, which decides
// which edges get pruned. `type` is absent because upstream never inspects it:
// a `type: "project"` entry becomes an ordinary node.
type assetsTargetEntry struct {
	Dependencies orderedMap[string] `json:"dependencies"`

	// Build, Compile and Runtime are decoded for presence alone — which kinds
	// of asset the package contributes, never what they are. See buildOnly.
	Build   json.RawMessage `json:"build"`
	Compile json.RawMessage `json:"compile"`
	Runtime json.RawMessage `json:"runtime"`
}

// buildOnly reports whether the package contributes MSBuild logic and nothing
// the project compiles against or runs.
//
// A section counts as present even when its only entry is NuGet's `_._` empty
// placeholder. NETStandard.Library resolves exactly that way — compile and
// runtime hold `lib/netstandard1.0/_._` and nothing else — and it is a package
// to report, so reading the placeholder as "no assets" would drop it.
func (e *assetsTargetEntry) buildOnly() bool {
	return len(e.Build) > 0 && len(e.Compile) == 0 && len(e.Runtime) == 0
}

// assetsProject is the `project` section: what the project declares about
// itself, as distinct from what the restore resolved for it.
//
// restore.projectPath is read upstream only to locate a .csproj for the dotnet
// CLI, which this resolver never runs, so it is omitted.
type assetsProject struct {
	Version    string                             `json:"version"`
	Restore    assetsProjectRestore               `json:"restore"`
	Frameworks orderedMap[assetsProjectFramework] `json:"frameworks"`
}

// assetsProjectRestore is the restore metadata NuGet records for the project.
// The project name is reported only with --assets-project-name. The declared
// frameworks are compared with the restored ones in validate.
type assetsProjectRestore struct {
	ProjectName              string   `json:"projectName"`
	OriginalTargetFrameworks []string `json:"originalTargetFrameworks"`
}

type assetsProjectFramework struct {
	// TargetAlias is the short, user-facing moniker (e.g. "net7.0-windows")
	// where the framework key itself is a longer one ("net7.0-windows7.0"). It
	// is not always present.
	TargetAlias string `json:"targetAlias"`

	// Dependencies is the project's own reference list, and the only place the
	// file records who wrote a reference. Keyed by declared name, which NuGet
	// treats case-insensitively.
	Dependencies map[string]assetsProjectDependency `json:"dependencies"`
}

// assetsProjectDependency is one of the project's references. Only the flag
// marking a reference the SDK added is read: the version range beside it is a
// minimum constraint, and the resolved version comes from `targets`.
type assetsProjectDependency struct {
	AutoReferenced bool `json:"autoReferenced"`
}

// UnmarshalJSON decodes the assets file, recording whether `project` was present
// at all — encoding/json cannot otherwise tell an absent object from an empty
// one.
func (a *projectAssets) UnmarshalJSON(data []byte) error {
	var raw struct {
		Targets                     orderedMap[orderedMap[assetsTargetEntry]] `json:"targets"`
		ProjectFileDependencyGroups map[string][]string                       `json:"projectFileDependencyGroups"`
		Project                     json.RawMessage                           `json:"project"`
		Logs                        []assetsLog                               `json:"logs"`
		PackageFolders              json.RawMessage                           `json:"packageFolders"`
		Libraries                   json.RawMessage                           `json:"libraries"`
	}

	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("decoding project assets: %w", err)
	}

	a.Targets = raw.Targets
	a.ProjectFileDependencyGroups = raw.ProjectFileDependencyGroups
	a.Logs = raw.Logs
	// packageFolders and libraries feed only component metadata labels. They
	// are decoded leniently, so a shape the graph never needed cannot fail the
	// file. An unexpected packageFolders leaves every package unlabeled; an
	// unexpected libraries entry leaves only that package unlabeled, as
	// snyk-nuget-plugin does.
	if json.Unmarshal(raw.PackageFolders, &a.PackageFolders) != nil {
		a.PackageFolders = orderedMap[json.RawMessage]{}
	}
	a.Libraries = decodeLibraries(raw.Libraries)
	a.projectPresent = len(raw.Project) > 0 && string(raw.Project) != "null"

	if a.projectPresent {
		if err := json.Unmarshal(raw.Project, &a.Project); err != nil {
			return fmt.Errorf("decoding the project section of project assets: %w", err)
		}
	}

	return nil
}

// decodeLibraries decodes each libraries entry on its own, dropping only the
// entries whose shape is unexpected.
func decodeLibraries(data json.RawMessage) map[string]assetsLibrary {
	var entries map[string]json.RawMessage
	if json.Unmarshal(data, &entries) != nil {
		return nil
	}

	libraries := make(map[string]assetsLibrary, len(entries))
	for key, entry := range entries {
		var library assetsLibrary
		if json.Unmarshal(entry, &library) == nil {
			libraries[key] = library
		}
	}

	return libraries
}

// readProjectAssets loads, parses and validates a project.assets.json.
//
// path is read; displayPath is what messages name, since discovery hands out
// absolute paths and quoting one leaks the build agent's layout.
//
// Errors come from the error catalog: the dep-graph workflow only shows the user
// a message when snyk_errors.Error.Detail is set.
func readProjectAssets(path, displayPath string) (*projectAssets, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// Telling someone to re-run `dotnet restore` when the file is present but
		// unreadable sends them the wrong way.
		if errors.Is(err, fs.ErrNotExist) {
			return nil, snykecosystems.NewUnprocessableFileError(
				fmt.Sprintf("Could not find %s. Run `dotnet restore` on the project so the file is created.", displayPath),
				snyk_errors.WithCause(err),
			)
		}

		return nil, snykecosystems.NewUnprocessableFileError(
			fmt.Sprintf("Could not read %s: %v. The file is present but could not be opened, "+
				"which is a filesystem problem rather than a problem with the project.", displayPath, readFailureReason(err)),
			snyk_errors.WithCause(err),
		)
	}

	var assets projectAssets
	if err := json.Unmarshal(data, &assets); err != nil {
		return nil, snykecosystems.NewUnparseableManifestError(
			fmt.Sprintf("Could not parse %s as JSON. The restore that produced it may not have completed.", displayPath),
			snyk_errors.WithCause(err),
		)
	}

	if err := assets.validate(displayPath); err != nil {
		return nil, err
	}

	return &assets, nil
}

// readFailureReason reduces a read error to its cause. os.ReadFile returns a
// *fs.PathError whose Error() embeds the absolute path, which would leak the
// build agent's layout.
func readFailureReason(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}

	return err
}

// validate rejects assets files that cannot produce a graph, mirroring
// validateManifest in snyk-nuget-plugin's v3 parser.
//
// projectFileDependencyGroups may be absent — a project with no direct
// dependencies is legitimate — and project.version is not required.
func (a *projectAssets) validate(path string) error {
	switch {
	case !a.projectPresent:
		return snykecosystems.NewUnparseableManifestError(
			fmt.Sprintf("No project section was found in %s.", path),
		)
	case a.Project.Frameworks.Len() == 0:
		return snykecosystems.NewNoTargetFrameworksFoundError(
			fmt.Sprintf("No target frameworks were found in %s.", path),
		)
	case a.Targets.Len() == 0:
		return snykecosystems.NewUnparseableManifestError(
			fmt.Sprintf("No targets were found in %s. The restore that produced it may not have completed.", path),
		)
	}

	// A classic (non-SDK) project cannot cross-target, so NuGet restores every
	// declared alias against the project's own framework and writes that key
	// once per alias. Only one entry survives decoding, so reading it would
	// report one alias's packages under another alias's name.
	if declared := distinctFolded(a.Project.Restore.OriginalTargetFrameworks); declared > a.Project.Frameworks.Len() {
		return snykecosystems.NewUnparseableManifestError(
			fmt.Sprintf("%s records %d target frameworks, but the project declares %d.",
				path, a.Project.Frameworks.Len(), declared),
		)
	}

	// The moniker becomes the project's target runtime, which is part of its
	// identity, so a nameless framework is refused rather than carried.
	for _, framework := range a.targetFrameworks() {
		if framework == "" {
			return snykecosystems.NewNoTargetFrameworksFoundError(
				fmt.Sprintf("A target framework in %s has no name.", path),
			)
		}
	}

	return nil
}

// distinctFolded counts the distinct values, ignoring case, as NuGet does.
func distinctFolded(values []string) int {
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		seen[strings.ToLower(v)] = struct{}{}
	}

	return len(seen)
}

// targetFrameworks lists the project's frameworks in document order, preferring
// each entry's targetAlias over its key. The alias is the moniker users
// recognize, and is what gets reported as the target runtime.
func (a *projectAssets) targetFrameworks() []string {
	frameworks := make([]string, 0, a.Project.Frameworks.Len())

	for _, key := range a.Project.Frameworks.Keys() {
		framework, _ := a.Project.Frameworks.Get(key)
		if framework.TargetAlias != "" {
			frameworks = append(frameworks, framework.TargetAlias)
			continue
		}

		frameworks = append(frameworks, key)
	}

	return frameworks
}

// assetsFrameworkName converts a target framework to the form used as a
// `targets` key, for the three families where the sections disagree: `targets`
// uses long monikers before net5.0 (".NETCoreApp,Version=v3.1") where
// project.frameworks uses the short one.
//
// snyk-nuget-plugin reads these from the SDK and only handles netstandard. The
// mappings are mechanical, so derive all three — otherwise a pre-net5 framework
// in a multi-target project cannot be attributed. net5.0 and later, and anything
// unrecognized, are returned unchanged.
func assetsFrameworkName(framework string) string {
	if version, ok := shortFrameworkVersion(framework, netstandardPrefix); ok {
		return ".NETStandard,Version=v" + version
	}

	if version, ok := shortFrameworkVersion(framework, netcoreappPrefix); ok {
		return ".NETCoreApp,Version=v" + version
	}

	if version, ok := netFrameworkVersion(framework); ok {
		return ".NETFramework,Version=v" + version
	}

	return framework
}

// shortFrameworkVersion returns the dotted version following prefix. The
// remainder must start with a digit, or "netstandardapp1.5" — a real moniker —
// becomes ".NETStandard,Version=vapp1.5", which exists nowhere.
func shortFrameworkVersion(framework, prefix string) (string, bool) {
	version, ok := strings.CutPrefix(framework, prefix)
	if !ok || version == "" || !isDigit(version[0]) {
		return "", false
	}

	return version, true
}

// netFrameworkVersion expands a .NET Framework moniker's compact version, each
// digit its own component: net48 is v4.8, net472 is v4.7.2. Only an all-digit
// remainder qualifies, so net5.0 and later are left alone. A bare "net4" is
// v4.0 (NuGet/Home#1371).
func netFrameworkVersion(framework string) (string, bool) {
	digits, ok := strings.CutPrefix(framework, netPrefix)
	if !ok || digits == "" || len(digits) > maxNetFrameworkDigits {
		return "", false
	}

	for i := range len(digits) {
		if !isDigit(digits[i]) {
			return "", false
		}
	}

	if len(digits) == 1 {
		return digits + ".0", true
	}

	components := make([]string, 0, len(digits))
	for i := range len(digits) {
		components = append(components, digits[i:i+1])
	}

	return strings.Join(components, "."), true
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// matchTargetsKey finds the `targets` key describing the given framework.
// Platform versions drift in both directions ("net8.0-windows" against
// "net8.0-windows7.0"), so a match in either direction is accepted.
//
// Two departures from upstream, both stopping one framework being resolved
// against another's packages:
//
//   - Longest match wins, not first in document order. For net8.0;net8.0-windows
//     the keys are "net8.0" and "net8.0-windows7.0"; taking the first hands the
//     Windows framework the non-Windows package set.
//   - The positional fallback applies only to a single-target project. Upstream
//     falls back unconditionally, so netcoreapp3.1;net472 reports the netcoreapp
//     packages twice and drops net472's.
//
// Returns "" when no key can be attributed; the caller reports the failure
// rather than guessing.
func (a *projectAssets) matchTargetsKey(framework string) string {
	// Both spellings stay in play: a mapping that does not apply to this project
	// must not rule out the name the project declared.
	names := []string{framework}
	if remapped := assetsFrameworkName(framework); remapped != framework {
		names = append(names, remapped)
	}

	for _, name := range names {
		if _, ok := a.Targets.Get(name); ok {
			return name
		}
	}

	keys := a.Targets.Keys()

	longest := ""

	for _, key := range keys {
		if !anyPrefixMatch(key, names) {
			continue
		}

		if len(key) > len(longest) {
			longest = key
		}
	}

	if longest != "" {
		return longest
	}

	if len(keys) == 1 {
		return keys[0]
	}

	return ""
}

// anyPrefixMatch reports whether key and any of names are a prefix of each
// other, in either direction.
func anyPrefixMatch(key string, names []string) bool {
	for _, name := range names {
		if strings.HasPrefix(key, name) || strings.HasPrefix(name, key) {
			return true
		}
	}

	return false
}

// selectTargetFramework picks the project's framework the user asked for,
// reporting false when the project declares none like it.
//
// Compared case-insensitively, because a moniker is user input here rather than
// a filesystem name - a --dotnet-target-framework=NET8.0 names the same
// framework as the net8.0 the project declared. The declared spelling is what
// comes back: the target runtime is part of a project's identity, so it stays a
// property of the project and not of the command line.
//
// Exact, never a prefix: matchTargetsKey reconciles a moniker with a `targets`
// key because both come from the manifest, whereas accepting "net8" for
// "net8.0" here would silently swallow a typo and report a graph under it.
func selectTargetFramework(frameworks []string, requested string) (string, bool) {
	for _, framework := range frameworks {
		if strings.EqualFold(framework, requested) {
			return framework, true
		}
	}

	return "", false
}

// directDependencies extracts the direct dependency names for a framework from
// projectFileDependencyGroups, less the build tooling the SDK injected (see
// sdkInjected).
// Entries look like "Newtonsoft.Json >= 13.0.3"; the constraint is ignored,
// since the resolved version comes from `targets`.
//
// Upstream indexes this map unguarded and throws when the key is missing, taking
// down the scan. Degrade instead: use the sole group where there is one, and
// otherwise report no direct dependencies.
func (a *projectAssets) directDependencies(targetsKey string) []string {
	entries, ok := a.ProjectFileDependencyGroups[targetsKey]
	if !ok {
		entries, ok = a.soleDependencyGroup()
		if !ok {
			return nil
		}
	}

	names := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	injected := a.sdkInjected(targetsKey)

	for _, entry := range entries {
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			continue
		}

		// Upstream keys these by name, so a repeated entry collapses. Keeping both
		// would walk the package twice and hang a pruned leaf off the root.
		name := fields[0]
		if _, duplicate := seen[name]; duplicate {
			continue
		}

		if _, sdkAdded := injected[strings.ToLower(name)]; sdkAdded {
			continue
		}

		seen[name] = struct{}{}
		names = append(names, name)
	}

	return names
}

// sdkInjected returns the lowercased names of the build tooling the SDK added
// to the framework reported under targetsKey. Two things have to hold: NuGet
// flagged the reference `autoReferenced`, and the package it resolved to is
// nothing but MSBuild logic.
//
// The pair the SDK injects for PublishAot and PublishTrimmed —
// Microsoft.DotNet.ILCompiler and Microsoft.NET.ILLink.Tasks — takes its
// version from whichever SDK ran the restore, so reporting them as the
// project's own dependencies moves the graph when the restoring SDK changes and
// the project did not. Neither resolves to anything the application compiles
// against or ships.
//
// The flag alone is too broad: NETStandard.Library and
// Microsoft.NETFramework.ReferenceAssemblies carry it too, and both stay in the
// graph. Their versions are fixed by the target framework rather than by the
// SDK, and the first of them does deliver assemblies.
//
// snyk-nuget-plugin reports every one of these, so this is a divergence from
// it, and a deliberate one rather than a port defect.
func (a *projectAssets) sdkInjected(targetsKey string) map[string]struct{} {
	autoReferenced := a.autoReferencedNames(targetsKey)
	if len(autoReferenced) == 0 {
		return nil
	}

	// A reference the restore did not resolve has no package to judge, so it is
	// reported rather than dropped.
	target, ok := a.Targets.Get(targetsKey)
	if !ok {
		return nil
	}

	injected := make(map[string]struct{}, len(autoReferenced))

	for _, key := range target.Keys() {
		name, _, found := strings.Cut(key, "/")
		if !found {
			continue
		}

		lowered := strings.ToLower(name)
		if _, added := autoReferenced[lowered]; !added {
			continue
		}

		if entry, _ := target.Get(key); entry.buildOnly() {
			injected[lowered] = struct{}{}
		}
	}

	return injected
}

// autoReferencedNames returns the lowercased names of the references NuGet
// recorded as the SDK's rather than the developer's, for the framework reported
// under targetsKey.
//
// project.frameworks is keyed by the moniker the project declared, which is not
// the `targets` key before net5.0, so each framework is mapped forwards to find
// the one describing targetsKey. The first match wins, which only matters for a
// project whose frameworks all resolve to a single `targets` key — there they
// already share a package set.
func (a *projectAssets) autoReferencedNames(targetsKey string) map[string]struct{} {
	for _, key := range a.Project.Frameworks.Keys() {
		if a.matchTargetsKey(key) != targetsKey {
			continue
		}

		framework, _ := a.Project.Frameworks.Get(key)
		names := make(map[string]struct{}, len(framework.Dependencies))

		for name, dependency := range framework.Dependencies {
			if dependency.AutoReferenced {
				names[strings.ToLower(name)] = struct{}{}
			}
		}

		return names
	}

	return nil
}

// soleDependencyGroup returns the only dependency group, when there is exactly
// one. Go cannot index a map, so reading the single value still needs a loop.
func (a *projectAssets) soleDependencyGroup() ([]string, bool) {
	if len(a.ProjectFileDependencyGroups) != 1 {
		return nil, false
	}

	for _, only := range a.ProjectFileDependencyGroups {
		return only, true
	}

	return nil, false
}

// resolvedPackage is one entry from a target framework's package set, with the
// casing and version the assets file considers authoritative.
type resolvedPackage struct {
	name    string
	version string
	deps    orderedMap[string]
}

// resolvePackages indexes a target framework's packages by lowercased name.
// NuGet names are case-insensitive and the assets file is inconsistent between
// its own sections; the casing on the `targets` key is the one to report.
//
// The version comes from the `targets` key too, never from a parent's
// dependencies map — that is only a minimum constraint, and reading it would
// miss transitive pinning and central package management.
//
// Where two keys differ only in case the later one wins, so iteration follows
// document order: a plain Go map would pick differently between runs.
func resolvePackages(target *orderedMap[assetsTargetEntry]) map[string]resolvedPackage {
	resolved := make(map[string]resolvedPackage, target.Len())

	for _, key := range target.Keys() {
		entry, _ := target.Get(key)

		name, rest, found := strings.Cut(key, "/")
		if !found {
			// A target key without a version is not something the format
			// produces; skip rather than emit a versionless package.
			continue
		}

		// Anything past the version is dropped, matching upstream's
		// `const [name, version] = key.split('/')` destructuring.
		version, _, _ := strings.Cut(rest, "/")

		resolved[strings.ToLower(name)] = resolvedPackage{
			name:    name,
			version: version,
			deps:    entry.Dependencies,
		}
	}

	return resolved
}

// isFilteredPackage reports whether a package should be left out of the graph.
// `runtime` and `runtime.native.*` describe platform-specific assets rather than
// dependencies a user can act on (dotnet/core#7568); upstream filters the same
// prefix, case-sensitively, against the declared name.
func isFilteredPackage(name string) bool {
	return strings.HasPrefix(name, filteredPackagePrefix)
}

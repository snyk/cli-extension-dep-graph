package discovery

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	snykecosystems "github.com/snyk/error-catalog-golang-public/opensource/ecosystems"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
)

const (
	logKeyFile    = "file"
	logKeyPath    = "path"
	logKeyDir     = "dir"
	logKeyError   = "error"
	logKeyPattern = "pattern"
	logKeyDepth   = "max_depth"
)

// findOptions configures file discovery behavior.
type findOptions struct {
	targetFiles  []string
	includeGlobs []string
	excludeGlobs []string
	maxDepth     int
}

// FindOption is a functional option for configuring file discovery.
type FindOption func(*findOptions)

// WithTargetFile adds a specific file to find. A target is rejected with an
// error naming the real path to pass instead when any component from the root
// down to the target is a symbolic link; a target outside the root only has its
// final component checked.
func WithTargetFile(file string) FindOption {
	return func(o *findOptions) {
		o.targetFiles = append(o.targetFiles, file)
	}
}

// WithTargetFiles adds multiple specific files to find.
func WithTargetFiles(files ...string) FindOption {
	return func(o *findOptions) {
		o.targetFiles = append(o.targetFiles, files...)
	}
}

// WithInclude adds a glob pattern for files to include (e.g., "requirements*.txt").
func WithInclude(pattern string) FindOption {
	return func(o *findOptions) {
		o.includeGlobs = append(o.includeGlobs, pattern)
	}
}

// WithIncludes adds multiple glob patterns for files to include.
func WithIncludes(patterns ...string) FindOption {
	return func(o *findOptions) {
		o.includeGlobs = append(o.includeGlobs, patterns...)
	}
}

// WithExclude adds a glob pattern for files/directories to exclude (e.g., "node_modules").
func WithExclude(pattern string) FindOption {
	return func(o *findOptions) {
		o.excludeGlobs = append(o.excludeGlobs, pattern)
	}
}

// WithExcludes adds multiple glob patterns for files/directories to exclude.
func WithExcludes(patterns ...string) FindOption {
	return func(o *findOptions) {
		o.excludeGlobs = append(o.excludeGlobs, patterns...)
	}
}

// WithMaxDepth limits how deep the walk descends, mirroring the CLI's
// --detection-depth. The value counts path segments relative to the scanned
// root, not directories traversed: 1 finds only files sitting directly in the
// root, 2 also finds files one directory down. Depth 0 is not "root only" —
// snyk/cli rejects --detection-depth<=0 outright (InvalidDetectionDepthValue),
// so any value <= 0 is treated as unset here. Unset means unlimited, again
// matching snyk/cli: it leaves levelsDeep undefined when the flag is absent,
// which makes its own depth check compare against NaN and never trip.
//
// Applies to the include-glob walk only; an explicit target file is always
// honored, as --detection-depth is a --all-projects flag in the CLI too.
func WithMaxDepth(depth int) FindOption {
	return func(o *findOptions) {
		o.maxDepth = depth
	}
}

// WithCommonExcludes adds common exclude patterns for files/directories.
func WithCommonExcludes() FindOption {
	return WithExcludes(commonExcludes...)
}

// FindResult represents a discovered file.
type FindResult struct {
	Path    string // Absolute path to the file
	RelPath string // Path relative to the root directory
}

// FindFiles discovers files in a directory based on the provided options.
// It efficiently traverses the directory tree and returns matching files.
//
// Finds all files specified in TargetFiles and all files matching any IncludeGlobs pattern.
// Exclude pattern filters out directories and files from both modes.
// Returns a deduplicated list of matching files.
//
// Symbolic links are never followed: the glob walk skips them, and a symlinked
// root or a target with a symlink at or below the root is an error. Symlinks in
// the directories above the root are allowed.
//
// The search can be canceled via the context.
func FindFiles(ctx context.Context, log logger.Logger, rootDir string, options ...FindOption) ([]FindResult, error) {
	if log == nil {
		log = logger.Nop()
	}

	// Apply options
	opts := &findOptions{
		targetFiles:  []string{},
		includeGlobs: []string{},
		excludeGlobs: []string{},
	}
	for _, opt := range options {
		opt(opts)
	}

	if err := validateInputs(rootDir, opts); err != nil {
		return nil, err
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve absolute path for %s: %w", rootDir, err)
	}

	cleanRoot := filepath.Clean(rootDir)
	if err := rejectSymlinks(filepath.Dir(cleanRoot), cleanRoot); err != nil {
		return nil, err
	}

	log.Debug(ctx, "Starting file discovery",
		logger.Attr("root_dir", absRoot),
		logger.Attr("target_files", opts.targetFiles),
		logger.Attr("include_globs", opts.includeGlobs),
		logger.Attr("exclude_globs", opts.excludeGlobs),
		logger.Attr(logKeyDepth, opts.maxDepth))

	// Use a map to deduplicate results by absolute path
	resultMap := make(map[string]FindResult)

	// Find all target files
	for _, targetFile := range opts.targetFiles {
		result, err := findTargetFile(ctx, log, absRoot, targetFile, opts.excludeGlobs)
		if err != nil {
			return nil, err
		}
		// Only add if not excluded (empty result means excluded)
		if result.Path != "" {
			resultMap[result.Path] = result
		}
	}

	// Walk directory for pattern matching if any globs specified
	if len(opts.includeGlobs) > 0 {
		globResults, err := walkDirectory(ctx, log, absRoot, opts)
		if err != nil {
			return nil, err
		}
		for _, result := range globResults {
			resultMap[result.Path] = result
		}
	}

	// Convert map to slice
	results := make([]FindResult, 0, len(resultMap))
	for _, result := range resultMap {
		results = append(results, result)
	}

	log.Info(ctx, "File discovery completed",
		logger.Attr("root_dir", absRoot),
		logger.Attr("files_found", len(results)))

	return results, nil
}

// validateInputs checks that required parameters are provided.
func validateInputs(rootDir string, opts *findOptions) error {
	if rootDir == "" {
		return fmt.Errorf("rootDir cannot be empty")
	}
	if opts == nil {
		return fmt.Errorf("opts cannot be nil")
	}
	if len(opts.targetFiles) == 0 && len(opts.includeGlobs) == 0 {
		return fmt.Errorf("at least one target file or include pattern must be specified")
	}

	// Validate include patterns
	for _, pattern := range opts.includeGlobs {
		if _, err := filepath.Match(pattern, "test"); err != nil {
			return fmt.Errorf("invalid include pattern %s: %w", pattern, err)
		}
	}

	// Validate exclude patterns
	for _, pattern := range opts.excludeGlobs {
		if _, err := filepath.Match(pattern, "test"); err != nil {
			return fmt.Errorf("invalid exclude pattern %s: %w", pattern, err)
		}
	}

	return nil
}

// findTargetFile attempts to find a specific file by path.
// Returns an error if the file is not found or is a directory.
// Returns nil error with empty result if the file is excluded.
func findTargetFile(ctx context.Context, log logger.Logger, absRoot, targetFile string, excludePatterns []string) (FindResult, error) {
	targetPath := targetFile
	if !filepath.IsAbs(targetPath) {
		targetPath = filepath.Join(absRoot, targetPath)
	}
	targetPath = filepath.Clean(targetPath)

	if err := rejectSymlinks(absRoot, targetPath); err != nil {
		return FindResult{}, err
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		return FindResult{}, fmt.Errorf("target file %s not found: %w", targetFile, err)
	}
	if info.IsDir() {
		return FindResult{}, fmt.Errorf("target file %s is a directory", targetFile)
	}

	relPath, err := filepath.Rel(absRoot, targetPath)
	if err != nil {
		log.Debug(ctx, "Failed to compute relative path for target file",
			logger.Attr(logKeyFile, targetPath),
			logger.Err(err))
		relPath = targetPath
	}

	// Check if excluded - return empty result but no error
	if isExcluded(ctx, log, filepath.Base(relPath), relPath, excludePatterns) {
		log.Debug(ctx, "Target file excluded by pattern", logger.Attr(logKeyFile, targetFile))
		return FindResult{}, nil
	}

	log.Debug(ctx, "Found target file", logger.Attr(logKeyFile, targetPath))
	return FindResult{
		Path:    targetPath,
		RelPath: relPath,
	}, nil
}

// rejectSymlinks returns an error for the first symlink on the way from
// absRoot down to path, so a symlinked parent cannot smuggle in files from
// elsewhere. A path outside absRoot only has its final component checked. A
// dangling link must be rejected here rather than reported as not found.
func rejectSymlinks(absRoot, path string) error {
	rel, err := filepath.Rel(absRoot, path)
	if err != nil || !filepath.IsLocal(rel) {
		absRoot, rel = filepath.Dir(path), filepath.Base(path)
	}
	cur := absRoot
	for _, segment := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, segment)
		if info, err := os.Lstat(cur); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			msg := fmt.Sprintf("Path %q is a symbolic link; Snyk does not follow symbolic links.", cur)
			if realPath, err := filepath.EvalSymlinks(cur); err == nil {
				msg = fmt.Sprintf("%s Use the real path instead: %q", msg, realPath)
			}
			return snykecosystems.NewUnprocessableFileError(msg)
		}
	}
	return nil
}

// FindRootFile looks up a plugin's root-level manifest. It returns nothing when
// dir/name is absent or a real directory, and otherwise goes through FindFiles
// so a symlinked (also dangling) manifest is rejected like any other target
// instead of being followed by a plain stat. name may be a path below dir
// (obj/project.assets.json). Any stat failure counts as absent, as it did for
// the plain os.Stat lookups this replaced.
func FindRootFile(ctx context.Context, log logger.Logger, dir, name string) ([]FindResult, error) {
	info, err := os.Lstat(filepath.Join(dir, name))
	if err == nil && !info.IsDir() {
		return FindFiles(ctx, log, dir, WithTargetFile(name))
	}
	return nil, nil
}

// walkDirectory traverses the directory tree and finds files matching the include pattern.
func walkDirectory(ctx context.Context, log logger.Logger, absRoot string, opts *findOptions) ([]FindResult, error) {
	// Pre-allocate with reasonable capacity to reduce allocations
	results := make([]FindResult, 0, 16)

	err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, err error) error {
		// Check for cancellation
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err != nil {
			log.Error(ctx, "Error accessing path", logger.Attr(logKeyPath, path), logger.Err(err))
			return nil // Continue walking despite errors
		}

		relPath, err := filepath.Rel(absRoot, path)
		if err != nil {
			log.Error(ctx, "Failed to compute relative path", logger.Attr(logKeyPath, path), logger.Err(err))
			return nil
		}

		// WalkDir reports a symlink to a directory as a non-directory entry, so
		// this also keeps the walk from ever descending through one.
		if d.Type()&fs.ModeSymlink != 0 {
			log.Debug(ctx, "Skipping symbolic link", logger.Attr(logKeyPath, relPath))
			return nil
		}

		// Handle directories
		if d.IsDir() {
			return handleDirectory(ctx, log, d, relPath, opts)
		}

		// Check exclusions and pattern match for files
		if shouldIncludeFile(ctx, log, d, relPath, opts) {
			results = append(results, FindResult{
				Path:    path,
				RelPath: relPath,
			})
			log.Debug(ctx, "Matched file", logger.Attr(logKeyFile, relPath))
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("error walking directory %s: %w", absRoot, err)
	}

	return results, nil
}

// handleDirectory checks if a directory should be pruned and returns
// fs.SkipDir if so, either because it is excluded or because descending into
// it could only yield files past the max depth.
func handleDirectory(ctx context.Context, log logger.Logger, d fs.DirEntry, relPath string, opts *findOptions) error {
	// Never exclude the root directory
	if relPath == "." {
		return nil
	}

	// Files inside this directory sit one segment deeper than the directory
	// itself, so a directory already at the limit cannot hold a match.
	if opts.maxDepth > 0 && pathDepth(relPath) >= opts.maxDepth {
		log.Debug(ctx, "Skipping directory beyond max depth",
			logger.Attr(logKeyDir, relPath),
			logger.Attr(logKeyDepth, opts.maxDepth))
		return fs.SkipDir
	}

	if len(opts.excludeGlobs) == 0 {
		return nil
	}

	name := d.Name()
	for _, pattern := range opts.excludeGlobs {
		// Check relative path first (more specific)
		matched, err := filepath.Match(pattern, relPath)
		if err != nil {
			log.Error(ctx, "Invalid exclude pattern for directory", logger.Attr(logKeyPattern, pattern), logger.Err(err))
			continue
		}
		if matched {
			log.Debug(ctx, "Excluding directory by path", logger.Attr(logKeyDir, relPath), logger.Attr(logKeyPattern, pattern))
			return fs.SkipDir
		}

		// Check directory name (matches anywhere in tree)
		matched, err = filepath.Match(pattern, name)
		if err != nil {
			log.Error(ctx, "Invalid exclude pattern for directory", logger.Attr(logKeyPattern, pattern), logger.Err(err))
			continue
		}
		if matched {
			log.Debug(ctx, "Excluding directory by name", logger.Attr(logKeyDir, name), logger.Attr(logKeyPattern, pattern))
			return fs.SkipDir
		}
	}

	return nil
}

// shouldIncludeFile determines if a file should be included in results.
// Returns true if the file matches any of the include globs and is not excluded.
func shouldIncludeFile(ctx context.Context, log logger.Logger, d fs.DirEntry, relPath string, opts *findOptions) bool {
	name := d.Name()

	// Check exclusions first (most likely to filter out files)
	if isExcluded(ctx, log, name, relPath, opts.excludeGlobs) {
		log.Debug(ctx, "Excluding file", logger.Attr(logKeyFile, relPath))
		return false
	}

	// Match against any include pattern (already validated in validateInputs)
	for _, pattern := range opts.includeGlobs {
		matched, err := filepath.Match(pattern, name)
		if err != nil {
			log.Error(ctx, "Invalid include pattern for file", logger.Attr(logKeyPattern, pattern), logger.Err(err))
			continue
		}
		if matched {
			return true
		}
	}

	return false
}

// isExcluded checks if a file/directory matches any of the exclude patterns.
// Checks both the name (for matching anywhere in tree) and relPath (for specific paths).
func isExcluded(ctx context.Context, log logger.Logger, name, relPath string, excludePatterns []string) bool {
	if len(excludePatterns) == 0 {
		return false
	}

	for _, pattern := range excludePatterns {
		// Check by name
		matched, err := filepath.Match(pattern, name)
		if err != nil {
			log.Error(ctx, "Invalid exclude pattern", logger.Attr(logKeyPattern, pattern), logger.Err(err))
			continue
		}
		if matched {
			return true
		}

		// Check by relative path
		matched, err = filepath.Match(pattern, relPath)
		if err != nil {
			log.Error(ctx, "Invalid exclude pattern", logger.Attr(logKeyPattern, pattern), logger.Err(err))
			continue
		}
		if matched {
			return true
		}
	}

	return false
}

// pathDepth counts the path segments in a root-relative path. The root itself
// ("." from filepath.Rel) is depth 0, a file directly in the root is depth 1.
func pathDepth(relPath string) int {
	if relPath == "." {
		return 0
	}
	return strings.Count(relPath, string(filepath.Separator)) + 1
}

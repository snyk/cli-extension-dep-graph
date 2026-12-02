# Brain

Durable notes for working in this repo. Keep entries short and free of internal details.

## Discovery and symlinks (`pkg/ecosystems/discovery`)

- `filepath.WalkDir` does not descend into symlinked directories, but it reports a symlink to a directory as a non-directory entry. Without an explicit `d.Type()&fs.ModeSymlink` check, a directory symlink whose name matches an include glob is returned as a file.
- A test that only puts a matching file behind a directory symlink cannot fail, because the walk never enters it. The discriminating case is a directory symlink whose own name matches the glob.
- `WithTargetFile` uses `os.Lstat`. A target whose final component is a symlink (including a dangling one) is rejected with a catalog `NewUnprocessableFileError` that names the real path from `filepath.EvalSymlinks`. Symlinked parent directories are still allowed, matching the in-flight snyk/cli change that rejects a symlinked scan root and skips symlinks below it.
- Both the target name and the real path are interpolated with `%q`. A malicious repository controls link names and targets, so raw control characters must not reach the terminal.
- `snykerrors.Error.Error()` returns only the title. Assert on `snyk_errors.Error.Detail` via `errors.As`.
- Plugins whose default mode calls `WithTargetFile("requirements.txt")` (pip, pipenv) now error on a symlinked root manifest. uv, cargo, pnpm, bun and gradle stat their root manifest themselves and are not covered yet.

## Environment

- `make test` needs `bun` on PATH (CI pins 1.2.19). If `bun.sh` is unreachable, `npm install bun@1.2.19` in a scratch directory and add its `node_modules/.bin` to PATH.
- `make test-python-integration` runs fine in the cloud environment.

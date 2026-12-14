//go:build !integration
// +build !integration

package pip

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/metadata"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/scatest"
)

// fakePython puts python3, python and pip stand-ins first on PATH (python
// too, so the plugin's fallback never reaches a real one in /usr/bin). Each
// reports a version for --version and, for `install`, prints report (or fails
// when report is empty). They record their working directory and arguments, one
// call per line, so tests can see how and where the plugin invoked them.
func fakePython(t *testing.T, report string) (argsLog string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell-script interpreter stand-in")
	}
	dir := t.TempDir()
	argsLog = filepath.Join(dir, "args.log")
	reportFile := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportFile, []byte(report), 0o600))
	pipStep := "cat '" + reportFile + "'"
	if report == "" {
		pipStep = "echo 'ERROR: Could not find a version that satisfies the requirement' >&2; exit 1"
	}
	script := "#!/bin/sh\necho \"$PWD $@\" >> '" + argsLog + "'\n" +
		// Like a pyenv shim, the version follows a .python-version in the
		// working directory.
		"if [ \"$1\" = --version ]; then v=3.12.1; [ -f .python-version ] && v=$(cat .python-version); [ \"$v\" = fail ] && exit 1; echo \"Python $v\"; exit 0; fi\n" +
		pipStep + "\n"
	for _, name := range []string{"python3", "python", "pip"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(script), 0o600))
		require.NoError(t, os.Chmod(filepath.Join(dir, name), 0o700))
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+"/bin"+string(os.PathListSeparator)+"/usr/bin")
	return argsLog
}

func TestPlugin_ComponentMetadata(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("alpha==1.0\n"), 0o600))
	fakePython(t, reportJSON(`{"url":"https://files.example/alpha-1.0.whl","archive_info":{"hashes":{"sha256":"`+sha256Hex+`"}}}`))

	for _, include := range []bool{true, false} {
		opts := ecosystems.NewPluginOptions().WithIncludeComponentMetadata(include)
		results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts)
		require.NoError(t, err)
		require.Len(t, results, 1)
		require.NoError(t, results[0].Error)
		assert.Equal(t, "3.12.1", results[0].ResolverMetadata.VersionBuildInfo[metadata.PythonVersion])

		var labels map[string]string
		for _, n := range results[0].DepGraph.Graph.Nodes {
			if n.NodeID == "alpha@1.0" && n.Info != nil {
				labels = n.Info.Labels
			}
		}
		if include {
			assert.Equal(t, map[string]string{"hash:sha-256": sha256Hex, "distribution:url": "https://files.example/alpha-1.0.whl"}, labels)
		} else {
			assert.Nil(t, labels, "flag off: graph unchanged")
		}
	}
}

// With component metadata requested, --file claims only requirements.txt;
// anything else is left for the plugin that owns it (pipenv, or
// snyk-python-plugin for setup.py and non-standard requirements names, which
// need --package-manager there). Without the flag --file is used as given.
func TestPlugin_TargetFileScoping(t *testing.T) {
	fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))
	for _, tt := range []struct {
		file  string
		claim bool
	}{
		{"requirements.txt", true},
		{"sub/requirements.txt", true},
		{"Pipfile", false},
		{"Pipfile.lock", false},
		{"setup.py", false},
		{"requirements-dev.txt", false},
		{"pyproject.toml", false},
	} {
		t.Run(tt.file, func(t *testing.T) {
			dir := t.TempDir()
			full := filepath.Join(dir, tt.file)
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
			require.NoError(t, os.WriteFile(full, []byte("alpha==1.0\n"), 0o600))

			opts := ecosystems.NewPluginOptions().WithTargetFile(tt.file)
			results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts)
			require.NoError(t, err)
			require.Len(t, results, 1, "flag off: --file is processed whatever its name")
			assert.Equal(t, []string{tt.file}, results[0].ProcessedFiles)

			results, err = scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts.WithIncludeComponentMetadata(true))
			require.NoError(t, err)
			if !tt.claim {
				assert.Empty(t, results)
				return
			}
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			assert.Equal(t, []string{tt.file}, results[0].ProcessedFiles)
		})
	}
}

// pip resolves bare and -e paths (`-e .`, `./pkg`) against its working
// directory; -r and -c are relative to the file. With component metadata
// requested, under --file or for a manifest at the root, that directory is
// the scan root, as when the CLI runs from it (`--file=deploy/requirements.txt`
// with `-e .` names the root project), and a sub-manifest found by
// --all-projects resolves from its own directory. The version probe runs
// where pip does. Without the flag both run in the process's working
// directory.
func TestPlugin_WorkingDirectory(t *testing.T) {
	cwd, err := os.Getwd()
	require.NoError(t, err)
	for _, tt := range []struct {
		name    string
		flag    bool
		opts    func(*ecosystems.SCAPluginOptions) *ecosystems.SCAPluginOptions
		wantRel string // relative to the scan root; "" means the process cwd
	}{
		{"flag on, --file uses the scan root", true, func(o *ecosystems.SCAPluginOptions) *ecosystems.SCAPluginOptions {
			return o.WithTargetFile("svc/requirements.txt")
		}, "."},
		{"flag on, --all-projects sub-manifest uses its directory", true, func(o *ecosystems.SCAPluginOptions) *ecosystems.SCAPluginOptions {
			return o.WithAllProjects(true)
		}, "svc"},
		{"flag off, --file uses the process cwd", false, func(o *ecosystems.SCAPluginOptions) *ecosystems.SCAPluginOptions {
			return o.WithTargetFile("svc/requirements.txt")
		}, ""},
		{"flag off, --all-projects uses the process cwd", false, func(o *ecosystems.SCAPluginOptions) *ecosystems.SCAPluginOptions {
			return o.WithAllProjects(true)
		}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "svc", "requirements.txt"), "-e .\n")
			argsLog := fakePython(t, reportJSON(""))

			_, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir,
				tt.opts(ecosystems.NewPluginOptions().WithIncludeComponentMetadata(tt.flag)))
			require.NoError(t, err)

			want := cwd
			if tt.wantRel != "" {
				want = filepath.Join(dir, tt.wantRel)
			}
			calls := loggedCalls(t, argsLog)
			require.Len(t, calls, 2)
			assert.Equal(t, want, strings.SplitN(calls[0], " ", 2)[0], calls[0])
			assert.Contains(t, calls[0], " --version")
			assert.Equal(t, want, strings.SplitN(calls[1], " ", 2)[0], calls[1])
			assert.Contains(t, calls[1], " install --dry-run")
		})
	}
}

// With the flag and --all-projects, each project reports the Python version
// of the interpreter its own pip run used, probed once per directory: a
// nested project's .python-version (pyenv) selects a different one. Without
// the flag there is one probe in the process's working directory.
func TestPlugin_PythonVersionPerWorkingDirectory(t *testing.T) {
	for _, include := range []bool{true, false} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "requirements.txt"), "alpha==1.0\n")
		writeFile(t, filepath.Join(dir, "svc", "requirements.txt"), "alpha==1.0\n")
		writeFile(t, filepath.Join(dir, "svc", ".python-version"), "3.11.9\n")
		writeFile(t, filepath.Join(dir, "svc", "worker", "requirements.txt"), "alpha==1.0\n")
		writeFile(t, filepath.Join(dir, "svc", "worker", ".python-version"), "3.11.9\n")
		argsLog := fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))

		results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir,
			ecosystems.NewPluginOptions().WithIncludeComponentMetadata(include).WithAllProjects(true))
		require.NoError(t, err)
		require.Len(t, results, 3)

		got := map[string]string{}
		for _, r := range results {
			require.NoError(t, r.Error)
			got[r.ProcessedFiles[0]] = r.ResolverMetadata.VersionBuildInfo[metadata.PythonVersion]
		}
		probes := 0
		for _, call := range loggedCalls(t, argsLog) {
			if strings.HasSuffix(call, " --version") {
				probes++
			}
		}

		if include {
			assert.Equal(t, map[string]string{
				"requirements.txt":                                 "3.12.1",
				filepath.Join("svc", "requirements.txt"):           "3.11.9",
				filepath.Join("svc", "worker", "requirements.txt"): "3.11.9",
			}, got)
			assert.Equal(t, 3, probes, "one probe per distinct working directory")
		} else {
			for file, version := range got {
				assert.Equal(t, "3.12.1", version, file)
			}
			assert.Equal(t, 1, probes, "flag off: a single probe")
		}
	}
}

// Without the flag a missing interpreter fails the plugin. With it,
// each project whose probe failed gets that error on its own result, so its
// siblings still resolve.
func TestPlugin_MissingInterpreter(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "requirements.txt"), "alpha==1.0\n")
	t.Setenv("PATH", t.TempDir())

	_, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.ErrorContains(t, err, "failed to detect Python version")

	results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithIncludeComponentMetadata(true))
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.ErrorContains(t, results[0].Error, "failed to detect Python version")
	assert.Equal(t, []string{"requirements.txt"}, results[0].ProcessedFiles)
}

// fakeInterpreter puts an interpreter called name first on PATH. It reports
// Python 3.11.9 for --version and otherwise runs body. Each call is logged with
// the interpreter's name, unlike fakePython's, so the two can be told apart.
func fakeInterpreter(t *testing.T, name, body string) (argsLog string) {
	t.Helper()
	dir := t.TempDir()
	argsLog = writeInterpreter(t, filepath.Join(dir, name), body)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return argsLog
}

func writeInterpreter(t *testing.T, path, body string) (argsLog string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell-script interpreter stand-in")
	}
	argsLog = path + ".log"
	script := "#!/bin/sh\necho \"$PWD " + filepath.Base(path) + " $@\" >> '" + argsLog + "'\n" +
		"if [ \"$1\" = --version ]; then echo 'Python 3.11.9'; exit 0; fi\n" + body + "\n"
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(script), 0o600))
	require.NoError(t, os.Chmod(path, 0o700))
	return argsLog
}

func assertCatalogCode(t *testing.T, err error, code string) {
	t.Helper()
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, code, catalogErr.ErrorCode)
}

// --command names the interpreter that probes the version and runs pip, with
// and without component metadata, and python3, python and pip are not used.
func TestPlugin_Command(t *testing.T) {
	for _, include := range []bool{true, false} {
		t.Run(fmt.Sprintf("component metadata %t", include), func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "requirements.txt"), "alpha==1.0\n")
			defaultLog := fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))
			argsLog := fakeInterpreter(t, "python3.11", "echo '"+reportJSON(`{"url":"https://h/a.whl"}`)+"'")

			flags := []string{"--command=python3.11"}
			if include {
				flags = append(flags, "--include-component-metadata")
			}
			opts, err := ecosystems.NewPluginOptionsFromRawFlags(flags)
			require.NoError(t, err)

			results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts)
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			assert.Equal(t, "3.11.9", results[0].ResolverMetadata.VersionBuildInfo[metadata.PythonVersion])

			calls := loggedCalls(t, argsLog)
			require.Len(t, calls, 2)
			assert.Contains(t, calls[0], " python3.11 --version")
			assert.Contains(t, calls[1], " python3.11 -m pip install --dry-run")
			assert.NoFileExists(t, defaultLog, "python3, python and pip are not run")
		})
	}
}

// A relative --command is relative to the CLI's working directory, as in legacy,
// not to the directory pip runs in.
func TestPlugin_CommandRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeFile(t, filepath.Join(dir, "svc", "requirements.txt"), "alpha==1.0\n")
	fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))
	argsLog := writeInterpreter(t, filepath.Join(dir, "venv", "bin", "py"), "echo '"+reportJSON(`{"url":"https://h/a.whl"}`)+"'")

	opts, err := ecosystems.NewPluginOptionsFromRawFlags([]string{"--command=venv/bin/py", "--include-component-metadata", "--all-projects"})
	require.NoError(t, err)
	results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)
	assert.Equal(t, "3.11.9", results[0].ResolverMetadata.VersionBuildInfo[metadata.PythonVersion])
	assert.Contains(t, loggedCalls(t, argsLog)[1], " py -m pip install --dry-run")
}

// An interpreter that cannot run fails the scan with a catalog error, and the
// plugin does not fall back to python3 or python.
func TestPlugin_CommandInterpreterMissing(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "requirements.txt"), "alpha==1.0\n")
	defaultLog := fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))

	opts, err := ecosystems.NewPluginOptionsFromRawFlags([]string{"--command=no-such-python"})
	require.NoError(t, err)
	_, err = scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts)
	require.Error(t, err)
	assertCatalogCode(t, err, "SNYK-OS-PYTHON-0009")

	opts, err = ecosystems.NewPluginOptionsFromRawFlags([]string{"--command=no-such-python", "--include-component-metadata"})
	require.NoError(t, err)
	results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Error(t, results[0].Error)
	assertCatalogCode(t, results[0].Error, "SNYK-OS-PYTHON-0009")

	assert.NoFileExists(t, defaultLog, "python3, python and pip are not run")
}

// An interpreter without pip is an installation failure, not a generic one.
func TestPlugin_CommandWithoutPip(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "requirements.txt"), "alpha==1.0\n")
	fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))
	fakeInterpreter(t, "python3.11", "echo '/usr/bin/python3.11: No module named pip' >&2; exit 1")

	opts, err := ecosystems.NewPluginOptionsFromRawFlags([]string{"--command=python3.11"})
	require.NoError(t, err)
	results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, opts)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Error(t, results[0].Error)
	assertCatalogCode(t, results[0].Error, "SNYK-OS-PYTHON-0009")
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, results[0].Error, &catalogErr)
	assert.Contains(t, catalogErr.Detail, "pip is not installed")
}

// Legacy runs --command through a shell only on Windows, where `py -3` is two
// words; elsewhere the whole value names the program.
func TestParseInterpreter(t *testing.T) {
	for _, tt := range []struct {
		command, goos string
		want          []string
	}{
		{"", "linux", nil},
		{"", "windows", nil},
		{"python3.11", "linux", []string{"python3.11"}},
		{"/opt/my python/bin/python", "linux", []string{"/opt/my python/bin/python"}},
		{"py -3", "linux", []string{"py -3"}},
		{"py -3", "windows", []string{"py", "-3"}},
		{"  py   -3.11 ", "windows", []string{"py", "-3.11"}},
		{`"C:\Program Files\Python311\python.exe" -3`, "windows", []string{`C:\Program Files\Python311\python.exe`, "-3"}},
	} {
		assert.Equal(t, tt.want, parseInterpreter(tt.command, tt.goos), "%q on %s", tt.command, tt.goos)
	}
}

// With the flag, a failed probe in one project's directory costs only that
// project: its siblings are probed and resolved as usual.
func TestPlugin_FailedProbeFailsOnlyItsProject(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "requirements.txt"), "alpha==1.0\n")
	writeFile(t, filepath.Join(dir, "broken", "requirements.txt"), "alpha==1.0\n")
	writeFile(t, filepath.Join(dir, "broken", ".python-version"), "fail\n")
	fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))

	results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir,
		ecosystems.NewPluginOptions().WithIncludeComponentMetadata(true).WithAllProjects(true))
	require.NoError(t, err)
	require.Len(t, results, 2)

	byFile := map[string]ecosystems.SCAResult{}
	for _, r := range results {
		byFile[r.ProcessedFiles[0]] = r
	}
	assert.NoError(t, byFile["requirements.txt"].Error)
	assert.NotNil(t, byFile["requirements.txt"].DepGraph)
	assert.ErrorContains(t, byFile[filepath.Join("broken", "requirements.txt")].Error, "failed to detect Python version")
}

// Without the flag the plugin keeps main's discovery and project identity.
func TestPlugin_FlagOffDiscoveryAndIdentity(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"requirements.txt", "node_modules/pkg/requirements.txt"} {
		writeFile(t, filepath.Join(dir, f), "alpha==1.0\n")
	}
	got, err := Plugin{}.discoverRequirementsFiles(t.Context(), logger.Nop(), dir, ecosystems.NewPluginOptions().WithAllProjects(true))
	require.NoError(t, err)
	assert.Len(t, got, 2, "node_modules is not excluded")

	fakePython(t, reportJSON(`{"url":"https://h/a.whl"}`))
	results, err := scatest.Run(t.Context(), Plugin{}, logger.Nop(), dir, ecosystems.NewPluginOptions())
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Nil(t, results[0].ProjectDescriptor.Identity.TargetFile, "identity unchanged from main")
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func loggedCalls(t *testing.T, argsLog string) []string {
	t.Helper()
	b, err := os.ReadFile(argsLog)
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

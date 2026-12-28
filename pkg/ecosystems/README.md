# Ecosystems Package

The `ecosystems` package provides a unified plugin interface for discovering and building dependency graphs across multiple package managers and programming language ecosystems.

## Purpose

Modern software projects use diverse package managers (pip, npm, maven, gradle, etc.) to manage dependencies. Each ecosystem has its own format for declaring and resolving dependencies. This package standardizes how dependency graphs are discovered, built, and represented, regardless of the underlying package manager.

### Key Goals

1. **Unified Interface**: Provide a consistent API for dependency graph generation across all package managers
2. **Extensibility**: Make it easy to add support for new ecosystems without modifying core code
3. **Type Safety**: Leverage Go's type system to catch errors at compile time
4. **Testability**: Enable dependency injection and mocking for robust testing
5. **Ecosystem Isolation**: Keep ecosystem-specific logic contained within dedicated plugins

## Architecture

### Core Interface

Every plugin implements the `SCAPlugin` interface to:
- **Discover** dependency manifests in a directory (e.g., `requirements.txt`, `package.json`)
- **Resolve** dependencies using the ecosystem's native tooling
- **Build** a standardized dependency graph representation
- **Return** results with metadata about the analysis

## Data Structures

### DepGraph: Snyk Dependency Graph Format

The `SCAResult.DepGraph` field uses the standard Snyk dependency graph format from `github.com/snyk/dep-graph/go/pkg/depgraph`:

```go
import "github.com/snyk/dep-graph/go/pkg/depgraph"

type SCAResult struct {
    DepGraph          *depgraph.DepGraph         `json:"depGraph,omitempty"`
    ProjectDescriptor identity.ProjectDescriptor `json:"projectDescriptor"`
    ResolverMetadata  *ResolverMetadata          `json:"meta,omitempty"`
    Error             error                      `json:"error,omitempty"`
}
```

#### DepGraph Structure

The `depgraph.DepGraph` type provides a standardized format for representing dependency graphs:

```json
{
  "schemaVersion": "1.3.0",
  "pkgManager": {
    "name": "pip"
  },
  "pkgs": [
    {
      "id": "root@0.0.0",
      "info": {
        "name": "root",
        "version": "0.0.0"
      }
    },
    {
      "id": "requests@2.31.0",
      "info": {
        "name": "requests",
        "version": "2.31.0"
      }
    }
  ],
  "graph": {
    "rootNodeId": "root-node",
    "nodes": [
      {
        "nodeId": "root-node",
        "pkgId": "root@0.0.0",
        "deps": [
          { "nodeId": "requests@2.31.0" }
        ]
      },
      {
        "nodeId": "requests@2.31.0",
        "pkgId": "requests@2.31.0",
        "deps": []
      }
    ]
  }
}
```

#### Key Components

| Field | Description |
|-------|-------------|
| `schemaVersion` | Version of the dep-graph schema (e.g., "1.3.0") |
| `pkgManager` | Package manager info with `name` (e.g., "pip", "npm") |
| `pkgs` | Array of all packages with `id` and `info` (name, version) |
| `graph.rootNodeId` | ID of the root node in the graph |
| `graph.nodes` | Array of nodes, each with `nodeId`, `pkgId`, and `deps` |

#### Building a DepGraph

Use the `depgraph.Builder` to construct dependency graphs:

```go
import "github.com/snyk/dep-graph/go/pkg/depgraph"

// Create a builder with package manager and root package info
builder, err := depgraph.NewBuilder(
    &depgraph.PkgManager{Name: "pip"},
    &depgraph.PkgInfo{Name: "root", Version: "0.0.0"},
)
if err != nil {
    return nil, err
}

// Add package nodes
builder.AddNode("requests@2.31.0", &depgraph.PkgInfo{
    Name:    "requests",
    Version: "2.31.0",
})

// Connect dependencies
rootNode := builder.GetRootNode()
err = builder.ConnectNodes(rootNode.NodeID, "requests@2.31.0")
if err != nil {
    return nil, err
}

// Build the final graph
depGraph := builder.Build()
```

### SCAResult: Analysis Output

```go
type SCAResult struct {
    DepGraph          *depgraph.DepGraph         `json:"depGraph,omitempty"`
    ProjectDescriptor identity.ProjectDescriptor `json:"projectDescriptor"`
    ResolverMetadata  *ResolverMetadata          `json:"meta,omitempty"`
    Error             error                      `json:"error,omitempty"`
}
```

Each result contains:
- **DepGraph**: The complete dependency graph using Snyk's standard format
- **ProjectDescriptor**: Project identity information (type, target file, runtime)
- **ResolverMetadata**: Information about the resolver/plugin that performed the analysis
- **Error**: Any error encountered during analysis (optional)

### ProjectDescriptor

```go
type ProjectDescriptor struct {
    Identity ProjectIdentity `json:"identity"`
}

type ProjectIdentity struct {
    ProjectType       string  `json:"type,omitempty"`           // Project type (e.g., "npm", "maven", "pip")
    TargetFile        *string `json:"targetFile,omitempty"`     // Manifest/build file path
    TargetRuntime     *string `json:"targetRuntime,omitempty"`  // Runtime environment
    RootComponentName string  `json:"rootComponentName,omitempty"` // Root component name
}
```

The `ProjectDescriptor` contains project identity information that uniquely identifies what was analyzed. This includes the project type (ecosystem), the specific manifest file, and runtime details.

### ResolverMetadata

```go
type ResolverMetadata struct {
    PluginName       string            `json:"pluginName"`       // Name of the plugin/resolver
    VersionBuildInfo map[string]string `json:"versionBuildInfo"` // Version and build information
}
```

**Standard keys** are available in the `metadata` package:

```go
import "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/metadata"

// Available keys:
const (
    // Gradle ecosystem
    metadata.GradleVersion  = "gradleVersion"
    metadata.JavaVersion    = "javaVersion" 
    
    // Python ecosystem
    metadata.PythonVersion  = "pythonVersion"
    
    // General build info
    metadata.BuildTimestamp = "buildTimestamp"
)
```

**Example usage:**

```go
import "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/metadata"

resolverMetadata := ResolverMetadata{
    PluginName: "gradle",
    VersionBuildInfo: map[string]string{
        metadata.GradleVersion:  "8.5",
        metadata.JavaVersion:    "17.0.1", 
        metadata.BuildTimestamp: "2024-01-01T12:00:00Z",
    },
}
```

Plugins return `PluginResult`, where:
* `Results` contains depgraphs and other data. Multiple findings are permitted to allow for workspaces and other scenarios where more than one project are found within an ecosytem.
* `ProcessedFiles` contains files that other plugins should not handle (either because the plugin has processed them directly, e.g. `uv.lock` for uv, or because it is associated with the handled project, e.g. `pyproject.toml` or `requirements.txt` associated with a uv project).

## Usage Examples

### Basic Usage

```go
import (
    "context"
    "fmt"
    "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
    "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/python/pip"
)

func main() {
    plugin := &pip.Plugin{}
    options := ecosystems.NewPluginOptions().
        WithTargetFile("requirements.txt")
    
    result, err := plugin.BuildDepGraphsFromDir(
        context.Background(),
        logger.Nop(),
        "/path/to/python/project",
        options,
    )
    if err != nil {
        // Handle error
    }
    
    for _, scaResult := range result.Results {
        if scaResult.Error != nil {
            fmt.Printf("Error analyzing with %s: %v\n", scaResult.ResolverMetadata.PluginName, scaResult.Error)
            continue
        }

        fmt.Printf("Package Manager: %s\n", scaResult.DepGraph.PkgManager.Name)
        fmt.Printf("Total Packages: %d\n", len(scaResult.DepGraph.Pkgs))
    }
}
```

### Analyzing All Projects

```go
options := ecosystems.NewPluginOptions().
    WithAllProjects(true)

result, err := plugin.BuildDepGraphsFromDir(ctx, logger.Nop(), "/path/to/monorepo", options)
// Returns results for all requirements.txt files found
```

### Handling Errors in Results

```go
for _, result := range result.Results {
    if result.Error != nil {
        // Individual file failed, but others may have succeeded
        log.Printf("Failed to analyze with %s: %v", result.ResolverMetadata.PluginName, result.Error)
        continue
    }
    
    // Process successful result
    processDepGraph(result.DepGraph)
}
```

## Adding a New Plugin

To add support for a new ecosystem:

1. **Create package directory**:
   ```
   pkg/ecosystems/<ecosystem>/<tool>/
   ```

2. **Implement the interface**:
   ```go
   package tool
   
   import (
       "context"
       "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems"
       "github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
   )
   
   type Plugin struct {
       // Plugin-specific fields
   }
   
   var _ ecosystems.SCAPlugin = (*Plugin)(nil)
   
   func (p *Plugin) BuildDepGraphsFromDir(
       ctx context.Context,
       log logger.Logger,
       dir string,
       options *ecosystems.SCAPluginOptions,
   ) (*ecosystems.PluginResult, error) {
       // 1. Discover manifest files in dir
       // 2. Resolve dependencies using ecosystem tooling
       // 3. Build depgraph.DepGraph using the builder
       // 4. Return PluginResult with results and processed files
   }

   // DetectionGlobs returns base-name globs for the files whose presence means this
   // plugin should run, so a caller holding only a file listing can choose it.
   func (p *Plugin) DetectionGlobs() []string {
       return []string{"tool.lock"}
   }

   // InputGlobs returns base-name globs for every file the plugin may read, a
   // superset of DetectionGlobs. A plugin that cannot name its files returns
   // ecosystems.AllFilesGlob.
   func (p *Plugin) InputGlobs() []string {
       return []string{"tool.lock", "tool.toml"}
   }
   ```

3. **Add ecosystem-specific options** (if needed):
   ```go
   // In options.go
   type MyEcosystemOptions struct {
       SpecificOption string
   }
   
   type SCAPluginOptions struct {
       Global      GlobalOptions
       Python      *PythonOptions
       MyEcosystem *MyEcosystemOptions  // Add here
   }
   ```

4. **Write tests**:
   ```go
   func TestPlugin_BuildDepGraphsFromDir(t *testing.T) {
       plugin := &Plugin{}
       options := ecosystems.NewPluginOptions()
       
       result, err := plugin.BuildDepGraphsFromDir(context.Background(), logger.Nop(), "./testdata", options)
       assert.NoError(t, err)
       assert.Len(t, result.Results, 1)
       assert.NotNil(t, result.Results[0].DepGraph)
       assert.Equal(t, "mymanager", result.Results[0].DepGraph.PkgManager.Name)
   }
   ```

5. **Forward arguments after `--`** (if the plugin runs a build tool): see [Arguments after `--`](#arguments-after---).

## Arguments after `--`

`snyk test [flags] -- <args>` passes `<args>` to the build tool a resolver runs, as the legacy plugins do. Snyk stops parsing its own flags at the first `--`, so `-- --init-script x.gradle` reaches the build tool rather than setting Snyk's `--init-script`.

```
snyk test -- --no-configure-on-demand -Dscan.tag.snyk
```

| Ecosystem | Honours `-- <args>` | Details |
|-----------|---------------------|---------|
| Gradle | Yes, with the new Gradle resolver (feature flag `internal-new-gradle-resolver`); the legacy resolver behaves as before | [Placement, caveats and legacy `--configuration`](./gradle/README.md#arguments-after---) |
| Cargo | Yes, behind feature flag `internal-cargo-resolver` | [Placement and caveats](./rust/cargo/README.md#arguments-after---) |
| .NET | No | The resolver reads files and runs no tool, so there is nothing to pass them to |
| JS (pnpm, bun) | No | The resolvers only read the lockfile (`pnpm list --lockfile-only`, `bun why`); no argument would fetch or build anything, only narrow the graph or break the output |
| Python (uv) | Yes, when the CLI uses SBOM resolution (`use-sbom-resolution`) | [Placement and caveats](./python/README.md#arguments-after---) |
| Python (pip, pipenv) | Yes, once the CLI runs these resolvers | [Placement and caveats](./python/README.md#arguments-after---) |
| Bazel | Not yet | The arguments are ignored, without a warning |

Update this table when an ecosystem starts consuming the arguments.

Every resolver that honours them gets all of them, so with `--all-projects` in a repo that mixes ecosystems, a flag meant for one tool reaches the others too. A tool that does not know the flag fails those projects: `-- --no-configure-on-demand`, for example, fails Cargo projects with `unexpected argument`. The legacy CLI also passes the same arguments to every plugin. To pass a tool-specific flag, scan that ecosystem's projects on their own, e.g. with `--file`.

### Consuming them in a plugin

Both option builders, `NewPluginOptionsFromRawFlags` (`pkg/ecosystems/options.go`) and `buildPluginOptions` (`pkg/depgraph/sbom_resolution.go`), put the arguments after the first `--` on `options.Global.BuildToolArgs`. It is nil when there is no `--`, or nothing after it. Each plugin decides where the arguments go in its invocation, relative to its own. The Gradle plugin appends them unchecked, as legacy does; see `buildExtraArgs` in the [Gradle plugin](./gradle/).

## Component metadata

`--include-component-metadata` adds hash and distribution URL labels to dep-graph nodes. sbom-export turns those labels into SBOM hashes and distribution references. The flag is off by default. `NewPluginOptionsFromRawFlags` and `buildPluginOptions` set `options.Global.IncludeComponentMetadata` from it, and the legacy CLI is given the same flag.

```
snyk test --include-component-metadata
```

```go
options := ecosystems.NewPluginOptions().WithIncludeComponentMetadata(true)
```

Labels sit on `node.info.labels`. Every hash on a node describes the same artifact as its `distribution:url`.

| Label | Value |
|-------|-------|
| `hash:<algorithm>` | Lowercase hex digest. Accepted algorithms are `md5`, `sha-1`, `sha-256`, `sha-384`, `sha-512`, `sha3-256`, `sha3-384` and `sha3-512`. Spellings such as `sha256` or `SHA-512` are rewritten to that form. A digest of the wrong width is dropped. |
| `distribution:url` | Absolute `http` or `https` URL of the file the hashes describe, or of the feed index when no file URL can be built. Credentials, the query string and the fragment are removed, and the host is lowercased. A MyGet URL shaped `/F/<feed>/auth/<key>/` is dropped. |

`ApplyTo` adds nothing when the node already has a hash or a distribution URL, so two artifacts are never mixed. Cargo and uv leave the graph unlabelled when the lockfile or export cannot be read. .NET omits labels for a package whose `.nupkg` is not on disk. None of these cases fail the scan, and the flag does not turn a resolver failure into success.

| Ecosystem | What is labelled | What is left out |
|-----------|------------------|------------------|
| Cargo | Registry crates. The hash is the `Cargo.lock` checksum (SHA-256 of the `.crate`). crates.io, and a sparse alternative registry whose cached `config.json` copies agree on a `dl` value, also get a download URL. | Git and path packages, workspace members, and a name and version locked from more than one source. An alternative registry with a git index has no URL. An unreadable lockfile yields no labels. |
| .NET | SHA-512 of the `.nupkg`, from NuGet's `.nupkg.sha512` sidecar or by hashing the file. nuget.org gets the flat-container file URL. Any other `http` or `https` feed gets its service index. The resolver does not call the feed. | Project references. A `packages.config` project gets the hash only, because that packages folder records no feed. A local or UNC folder has no URL. A relative global-packages path is skipped. |
| pip, pipenv | The archive pip selected, taken from the dry-run report. | VCS and directory installs. A local archive keeps the hash only. A Pipfile VCS entry that pip resolved by name is left unlabelled, because that archive is not the source the Pipfile named. |
| uv | The distribution file in the CycloneDX export, joined on the PEP 503 name and the exact version. Requires uv 0.12.5 or newer, the first release whose export hashes each distribution. | An older uv, or a version that cannot be read. A name and version whose components disagree on labels, including the root. Nodes already marked `pruned`. An export that cannot be read. |
| Gradle, JS, Bazel | | The flag is ignored. |

Two pip and pipenv constraints apply only while the flag is on. `--file` is claimed only for `requirements.txt` (pip) or a `Pipfile` (pipenv). Any other `--file` is left to the legacy plugin. pip runs in the scan root, or in the manifest's own directory for a nested manifest found by `--all-projects`, so `-e .` and bare paths resolve there. A Pipfile path entry whose path is missing, or is not a Python project, is left out of that install. Without the flag, path and file entries are resolved by name.

Build the labels with [`componentmetadata`](./componentmetadata) (`AddHash`, `AddBase64Hash`, `AddDistributionURL`, `ApplyTo`). Do not write the keys by hand.

## .NET project name prefix

`--project-name-prefix` is prepended to a derived .NET project name. The string is concatenated as given: no separator is added and nothing is trimmed, so a caller who wants `group/name` puts the slash in the prefix. Empty, the default, leaves every name unchanged. Surrounding whitespace is kept.

```
snyk test --project-name-prefix=group/app/
```

```go
options := ecosystems.NewPluginOptions().WithProjectNamePrefix("group/app/")
```

`NewPluginOptionsFromRawFlags` and `buildPluginOptions` set `options.Dotnet.ProjectNamePrefix` from the flag. When the value is non-empty, the legacy CLI is given the same flag.

The prefix applies in CLI identity and in SCM identity, and only to a name derived from the scan. A name the manifest recorded (`--assets-project-name`, or project.json `restore.projectName`) is left as recorded. CLI mode still names every project after the scan root, then prefixes that one name. SCM mode prefixes the manifest directory's name. The target file is unchanged. SCM imports leave the prefix empty, so names stay the directory names already monitored.

A claim-only result has no project name, so there is nothing to prefix. On the filesystem root, CLI mode, and SCM mode once a prefix is set, use `root` rather than the path separator. That matches snyk-nuget-plugin v4.7.0 `getRootName`. SCM mode without a prefix keeps `/`, so a project already monitored under that name is not duplicated.

## Design Principles

1. **Single Responsibility**: Each plugin focuses only on its ecosystem
2. **Dependency Inversion**: Depend on abstractions (interfaces), not concrete implementations
3. **Open/Closed**: Open for extension (new plugins), closed for modification (core interface)
4. **Interface Segregation**: Keep interfaces minimal and focused
5. **Don't Repeat Yourself**: Common functionality should be extracted to shared utilities

## References

- [Interface definition](./plugin_interface.go)
- [Configuration options](./options.go)
- [Python plugins](./python/)
- [Snyk dep-graph package](https://github.com/snyk/dep-graph)

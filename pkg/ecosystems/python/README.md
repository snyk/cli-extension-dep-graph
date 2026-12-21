# Python plugins

## When uv runs

`NewDefaultPluginRegistry` registers uv when either configuration key is true:

- `internal_snyk_cli_uv_enabled`, the config key for the remote flag `enableUvCLI`. [cli-extension-os-flows](https://github.com/snyk/cli-extension-os-flows) registers that pair, then copies `GetAllFlags()` over the same map. `GetAllFlags` omits this key so that copy does not replace the os-flows entry.
- `use-sbom-resolution`. That means the caller has already routed the project to uv, so the flag is not consulted again.

With neither key set, uv is not registered and the legacy plugin handles the project. Uv is ordered after bazel when bazel is registered; a registry without bazel still includes uv. Arguments after `--` are forwarded only once uv is registered, because there is no uv invocation otherwise. Placement is in [Arguments after `--`](#arguments-after---).

## Arguments after `--`

Which configuration registers uv is in [When uv runs](#when-uv-runs). Arguments after `--` (`snyk test -- <args>`) are appended, after the resolver's own arguments and in order, to:

- `pip install --dry-run --report -` for the pip and pipenv resolvers. The CLI does not run these resolvers yet; it will once they are registered for SBOM resolution (SCAS-1051).
- `uv export --locked` (or `--frozen`) for the uv resolver.

They are not checked. Useful ones include index and network settings (`--index-url`, `--extra-index-url`, `--trusted-host`, `--cert`, `--retries`, `--timeout`), `--python-version X --only-binary :all:` for pip to resolve for another Python, and `--offline` or `--extra`/`--all-extras` for uv. Some will not do what a scan needs:

- pip's `--no-deps` and uv's `--prune` drop dependencies, so the graph is incomplete without an error.
- pip's `--platform` is accepted, but environment markers are still evaluated for the local interpreter.
- Arguments that stop pip printing its JSON report, such as `-v` or `--report <path>`, fail the scan.
- uv's `--locked`, `--frozen` and `--format` clash with the resolver's own and fail.
- With `--all-projects`, arguments meant for another ecosystem's tool reach pip and uv too, and they fail with a usage error; see [Arguments after `--`](../README.md#arguments-after---).

The legacy plugin passed these arguments to its own script rather than to pip, so its options (`--allow-missing`, `--dev-deps`, `--only-provenance`, `--allow-empty`) are not supported here: pip and uv both fail with a usage error.

## `--command`

The pip resolver runs `<command> -m pip` and probes `<command> --version`, so `--command=python3.11` picks the interpreter that evaluates environment markers and `Requires-Python`. A relative path is resolved from the CLI's working directory. On Windows the value is split on whitespace outside double quotes (`py -3`), as legacy runs it through a shell there. A command that cannot run, or has no pip, fails the scan; the resolver does not fall back to `python3` or `python`.

The pipenv and uv resolvers ignore it: the legacy plugin ran a Pipfile through `pipenv run python`, and uv never runs Python.

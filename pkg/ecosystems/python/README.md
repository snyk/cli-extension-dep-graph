# Python plugins

## Arguments after `--`

Arguments after `--` (`snyk test -- <args>`) are appended, after the resolver's own arguments and in order, to:

- `pip install --dry-run --report -` for the pip and pipenv resolvers. The CLI does not run these resolvers yet; it will once they are registered for SBOM resolution (SCAS-1051).
- `uv export --locked` (or `--frozen`) for the uv resolver.

They are not checked. Useful ones include index and network settings (`--index-url`, `--extra-index-url`, `--trusted-host`, `--cert`, `--retries`, `--timeout`), `--python-version X --only-binary :all:` for pip to resolve for another Python, and `--offline` or `--extra`/`--all-extras` for uv. Some will not do what a scan needs:

- pip's `--no-deps` and uv's `--prune` drop dependencies, so the graph is incomplete without an error.
- pip's `--platform` is accepted, but environment markers are still evaluated for the local interpreter.
- Arguments that stop pip printing its JSON report, such as `-v` or `--report <path>`, fail the scan.
- uv's `--locked`, `--frozen` and `--format` clash with the resolver's own and fail.
- With `--all-projects`, arguments meant for another ecosystem's tool reach pip and uv too, and they fail with a usage error; see [Arguments after `--`](../README.md#arguments-after---).

The legacy plugin passed these arguments to its own script rather than to pip, so its options (`--allow-missing`, `--dev-deps`, `--only-provenance`, `--allow-empty`) are not supported here: pip and uv both fail with a usage error.

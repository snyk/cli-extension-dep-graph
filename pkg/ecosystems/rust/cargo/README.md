# Cargo plugin

## Arguments after `--`

Arguments after `--` (`snyk test -- <args>`) are appended to each `cargo tree` call, after the resolver's own arguments, in order. `cargo metadata`, which lists workspace members, does not receive them: it does not resolve dependencies, so it needs no registry or network settings, and `cargo tree` options would make it fail. Use them for registry and network settings, e.g. `--offline`, `--frozen` or `--config net.git-fetch-with-cli=true`.

They are not checked. Some will not do what a scan needs:

- `--depth`, `--prune` and `-i`/`--invert` change which dependencies `cargo tree` prints, so the graph is incomplete without an error.
- Arguments that stop `cargo tree` printing the tree, such as `-d`/`--duplicates` or `-Z help`, fail the scan with `no root package found`.
- `--manifest-path` scans a different crate from the discovered `Cargo.lock`.
- `--format`, `--prefix` and `--locked` are already set by the resolver, so cargo fails with `cannot be used multiple times`. `--locked` is set unless `--strict-out-of-sync=false` is given.
- With `--all-projects`, arguments meant for another ecosystem's tool reach cargo too, and cargo fails with `unexpected argument`; see [Arguments after `--`](../../README.md#arguments-after---).

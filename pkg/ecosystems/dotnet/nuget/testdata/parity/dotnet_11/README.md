# Parity fixture: dotnet_11

- `obj/project.assets.json` — restore output for `snyk-nuget-plugin`'s
  `test/fixtures/dotnetcore/dotnet_11`, written by SDK 11.0.100 and cut down to the fields this
  resolver reads. That also removes the machine paths.
- `snyk-nuget-plugin.json` — that fixture's `expected_depgraph-v3.json`, unwrapped from its
  `{"depGraph": …}` envelope. Last changed upstream in `1c8cd86` ("feat: [SCAS-987] add support
  for dotnet 11", #320).

SDK 11 writes version 4 of the file, which keys `targets` by the alias the project declared rather
than by a long moniker. The graph is small because the SDK prunes the framework's own packages
during the restore, so unlike `dotnet_6` it has no pruned nodes and no overridden versions.

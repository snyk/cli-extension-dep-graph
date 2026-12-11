package orchestrator

type registerOpt func(*PluginRegistry, *pluginEntry)

func withFeatureFlagCheck(flag flag) registerOpt {
	return func(reg *PluginRegistry, entry *pluginEntry) {
		if reg.ictx.GetConfiguration().GetBool(flag.Key) {
			return
		}
		entry.skip = true
	}
}

func withPluginDependencies(deps ...string) registerOpt {
	return func(_ *PluginRegistry, entry *pluginEntry) {
		entry.dependencies = append(entry.dependencies, deps...)
	}
}

// withAnyConfigEnabled skips the plugin unless at least one of the keys is set.
func withAnyConfigEnabled(keys ...string) registerOpt {
	return func(reg *PluginRegistry, entry *pluginEntry) {
		cfg := reg.ictx.GetConfiguration()
		for _, key := range keys {
			if cfg.GetBool(key) {
				return
			}
		}
		entry.skip = true
	}
}

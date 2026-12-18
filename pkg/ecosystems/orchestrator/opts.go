package orchestrator

import "github.com/snyk/go-application-framework/pkg/configuration"

type registerOpt func(*PluginRegistry, *pluginEntry)

func withFeatureFlagCheck(flag flag) registerOpt {
	return func(reg *PluginRegistry, entry *pluginEntry) {
		if reg.ictx.GetConfiguration().GetBool(flag.Key) {
			return
		}
		entry.skip = true
	}
}

// withAnyConfigEnabled registers the plugin when at least one of the keys is set.
func withAnyConfigEnabled(keys ...string) registerOpt {
	return func(reg *PluginRegistry, entry *pluginEntry) {
		if anyConfigEnabled(reg.ictx.GetConfiguration(), keys...) {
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

// anyConfigEnabled reports whether at least one of the keys is set.
func anyConfigEnabled(cfg configuration.Configuration, keys ...string) bool {
	for _, key := range keys {
		if cfg.GetBool(key) {
			return true
		}
	}
	return false
}

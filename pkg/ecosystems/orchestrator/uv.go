package orchestrator

import (
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/utils/git"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/remoteconv"
	"github.com/snyk/cli-extension-dep-graph/v2/internal/snykclient"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/python/uv"
)

// analyticsExtensionUvVersion is a CLI analytics field, kept apart from the
// resolver metadata key so changing one doesn't change the other.
const analyticsExtensionUvVersion = "uvVersion"

// reportUvVersion adds the uv version to CLI analytics, skipping a missing sink.
func reportUvVersion(ictx workflow.InvocationContext) func(string) {
	return func(version string) {
		if a := ictx.GetAnalytics(); a != nil {
			a.AddExtensionStringValue(analyticsExtensionUvVersion, version)
		}
	}
}

// newUvPlugin builds uv from the invocation context: the Snyk client, the
// remote SBOM converter and the remote repo URL all come from its configuration.
func newUvPlugin(ictx workflow.InvocationContext) uv.Plugin {
	cfg := ictx.GetConfiguration()
	client := snykclient.NewSnykClient(
		ictx.GetNetworkAccess().GetHttpClient(),
		cfg.GetString(configuration.API_URL),
		cfg.GetString(configuration.ORGANIZATION),
	)
	converter := remoteconv.NewRemoteSBOMConverter(client, logger.NewFromZerolog(ictx.GetEnhancedLogger()))
	return uv.NewPlugin(uv.NewClient(), converter, remoteRepoURL(cfg), uv.WithVersionObserver(reportUvVersion(ictx)))
}

func remoteRepoURL(cfg configuration.Configuration) string {
	return git.StripSchemeCredentials(cfg.GetString("remote-repo-url"))
}

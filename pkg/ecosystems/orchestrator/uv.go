package orchestrator

import (
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/remoteconv"
	"github.com/snyk/cli-extension-dep-graph/v2/internal/snykclient"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/conversion"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/python/uv"
)

// analyticsExtensionUvVersion is a CLI analytics field, kept apart from the
// resolver metadata key so changing one doesn't change the other.
const analyticsExtensionUvVersion = "uvVersion"

// ReportUvVersion adds the uv version to CLI analytics, skipping a missing sink.
func ReportUvVersion(ictx workflow.InvocationContext) func(string) {
	return func(version string) {
		if a := ictx.GetAnalytics(); a != nil {
			a.AddExtensionStringValue(analyticsExtensionUvVersion, version)
		}
	}
}

// NewUvPlugin builds the uv plugin with the analytics hook shared by every
// caller, so the registry and the SBOM flow report the uv version alike.
func NewUvPlugin(ictx workflow.InvocationContext, converter conversion.SBOMConverter, remoteRepoURL string) uv.Plugin {
	return uv.NewPlugin(uv.NewClient(), converter, remoteRepoURL, uv.WithVersionObserver(ReportUvVersion(ictx)))
}

// newRegistryUvPlugin builds uv from the invocation context, for callers that
// have no converter of their own.
func newRegistryUvPlugin(ictx workflow.InvocationContext) uv.Plugin {
	cfg := ictx.GetConfiguration()
	client := snykclient.NewSnykClient(
		ictx.GetNetworkAccess().GetHttpClient(),
		cfg.GetString(configuration.API_URL),
		cfg.GetString(configuration.ORGANIZATION),
	)
	converter := remoteconv.NewRemoteSBOMConverter(client, logger.NewFromZerolog(ictx.GetEnhancedLogger()))
	return NewUvPlugin(ictx, converter, cfg.GetString("remote-repo-url"))
}

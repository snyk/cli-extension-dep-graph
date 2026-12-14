package orchestrator

import (
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	gafmocks "github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/stretchr/testify/assert"
)

// recordingAnalytics records extension values; the embedded interface is nil,
// so any other call panics and shows up as a test failure.
type recordingAnalytics struct {
	analytics.Analytics
	calls []string
}

func (r *recordingAnalytics) AddExtensionStringValue(key, value string) {
	r.calls = append(r.calls, key+"="+value)
}

func TestReportUvVersion_AddsTheVersionToCLIAnalyticsOnce(t *testing.T) {
	ictx := gafmocks.NewMockInvocationContext(gomock.NewController(t))
	recorder := &recordingAnalytics{}
	ictx.EXPECT().GetAnalytics().Return(recorder).Times(1)

	reportUvVersion(ictx)("0.12.22")

	assert.Equal(t, []string{"uvVersion=0.12.22"}, recorder.calls)
}

func TestReportUvVersion_ToleratesNilAnalytics(t *testing.T) {
	ictx := gafmocks.NewMockInvocationContext(gomock.NewController(t))
	ictx.EXPECT().GetAnalytics().Return(nil).Times(1)

	assert.NotPanics(t, func() { reportUvVersion(ictx)("0.12.22") })
}

func TestRemoteRepoURL_StripsCredentials(t *testing.T) {
	tests := map[string]struct {
		flag     string
		expected string
	}{
		"empty":             {flag: "", expected: ""},
		"https credentials": {flag: "https://user:token@github.com/org/repo.git", expected: "https://github.com/org/repo.git"},
		"no credentials":    {flag: "https://github.com/org/repo.git", expected: "https://github.com/org/repo.git"},
		"scp style":         {flag: "git@github.com:org/repo.git", expected: "git@github.com:org/repo.git"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := configuration.NewWithOpts()
			cfg.Set("remote-repo-url", tt.flag)

			assert.Equal(t, tt.expected, remoteRepoURL(cfg))
		})
	}
}

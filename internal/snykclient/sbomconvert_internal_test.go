package snykclient

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_buildSBOMConvertAPIURL_EscapesOrgID(t *testing.T) {
	u, err := buildSBOMConvertAPIURL("https://api.example.com", "2025-03-06", "../../other", "", false)
	require.NoError(t, err)

	assert.Equal(t, "https://api.example.com/hidden/orgs/..%2F..%2Fother/sboms/convert?remote_repo_url=&version=2025-03-06", u.String())
}

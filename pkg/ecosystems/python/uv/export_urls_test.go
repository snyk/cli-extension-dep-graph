package uv

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Credentials are built at run time so that secret scanners do not flag the
// fixtures. uv percent-encodes '@', '?', '=' and '#' in qualifier values, but
// not ':' or '&'.
var (
	testSecret     = "s3" + "cret"
	encodedUserTok = "user:" + testSecret + "%40"
)

func TestRedactPurl(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "no qualifiers",
			in:   "pkg:pypi/torch@2.6.0%2Bcpu",
			want: "pkg:pypi/torch@2.6.0%2Bcpu",
		},
		{
			name: "clean download_url is unchanged",
			in:   "pkg:pypi/idna@3.6?download_url=https://files.example/p/idna-3.6-py3-none-any.whl",
			want: "pkg:pypi/idna@3.6?download_url=https://files.example/p/idna-3.6-py3-none-any.whl",
		},
		{
			name: "download_url loses credentials, query and fragment",
			in:   "pkg:pypi/pkg@1.0?download_url=https://" + encodedUserTok + "feed.example/pkg-1.0-py3-none-any.whl%3Ftoken%3D" + testSecret + "%23frag",
			want: "pkg:pypi/pkg@1.0?download_url=https://feed.example/pkg-1.0-py3-none-any.whl",
		},
		{
			name: "a raw ampersand in the URL query does not leak as a qualifier",
			in:   "pkg:pypi/pkg@1.0?download_url=https://feed.example/pkg.whl%3Fa%3D1&token%3D" + testSecret + "&b",
			want: "pkg:pypi/pkg@1.0?download_url=https://feed.example/pkg.whl",
		},
		{
			name: "vcs_url loses credentials, rev and commit",
			in:   "pkg:pypi/urllib3@2.2.0?vcs_url=https://" + encodedUserTok + "git.example/urllib3.git%3Frev%3D2.2.0%2304df048cf4b1c3790c56e26c659db764aad62d6f",
			want: "pkg:pypi/urllib3@2.2.0?vcs_url=https://git.example/urllib3.git",
		},
		{
			name: "repository_url loses credentials",
			in:   "pkg:pypi/filelock@3.13.1?repository_url=https://" + encodedUserTok + "index.example/simple",
			want: "pkg:pypi/filelock@3.13.1?repository_url=https://index.example/simple",
		},
		{
			name: "a URL SanitizeURL rejects is dropped",
			in:   "pkg:pypi/pkg@1.0?vcs_url=ssh://git%40git.example/pkg.git",
			want: "pkg:pypi/pkg@1.0",
		},
		{
			name: "other qualifiers and the subpath are kept",
			in:   "pkg:pypi/pkg@1.0?arch=x86_64&download_url=https://" + encodedUserTok + "feed.example/pkg.whl&os=linux#src/pkg",
			want: "pkg:pypi/pkg@1.0?arch=x86_64&download_url=https://feed.example/pkg.whl&os=linux#src/pkg",
		},
		{
			name: "qualifier keys match in any case",
			in:   "pkg:pypi/pkg@1.0?Download_URL=https://" + encodedUserTok + "feed.example/pkg.whl",
			want: "pkg:pypi/pkg@1.0?Download_URL=https://feed.example/pkg.whl",
		},
		{
			name: "qualifier keys match when percent-encoded",
			in:   "pkg:pypi/pkg@1.0?download%5Furl=https://" + encodedUserTok + "feed.example/pkg.whl",
			want: "pkg:pypi/pkg@1.0?download%5Furl=https://feed.example/pkg.whl",
		},
		{
			name: "a subpath after a URL qualifier is kept",
			in:   "pkg:pypi/pkg@1.0?download_url=https://" + encodedUserTok + "feed.example/pkg.whl%3Ft%3D1#src/pkg",
			want: "pkg:pypi/pkg@1.0?download_url=https://feed.example/pkg.whl#src/pkg",
		},
		{
			name: "an undecodable URL is dropped",
			in:   "pkg:pypi/pkg@1.0?download_url=https://feed.example/%zz",
			want: "pkg:pypi/pkg@1.0",
		},
		{
			name: "reserved characters in the sanitized URL are encoded",
			in:   "pkg:pypi/pkg@1.0?download_url=https://feed.example/a%2Bb%26c.whl",
			want: "pkg:pypi/pkg@1.0?download_url=https://feed.example/a%2Bb%26c.whl",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := redactPurl(tt.in)
			assert.Equal(t, tt.want, got)
			assert.NotContains(t, got, testSecret)
		})
	}
}

func TestRedactExportURLs_RedactsRootAndComponents(t *testing.T) {
	sbom := Sbom(`{
		"bomFormat": "CycloneDX",
		"version": 1,
		"metadata": {"component": {"name": "root", "purl": "pkg:pypi/root@1.0?download_url=https://` + encodedUserTok + `feed.example/root.whl"}},
		"components": [
			{
				"name": "pkg",
				"externalReferences": [
					{
						"type": "distribution",
						"url": "https://user:` + testSecret + `@feed.example/pkg.whl?token=` + testSecret + `",
						"hashes": [{"alg": "SHA-256", "content": "abc"}]
					},
					{"type": "distribution", "url": "https://feed.example/F/feed/auth/` + testSecret + `/pkg.whl"},
					{"type": "distribution", "url": 7},
					"not-an-object"
				]
			},
			{"name": "bad", "externalReferences": "not-a-list"},
			{"name": "none", "externalReferences": null},
			null
		]
	}`)

	got, err := redactExportURLs(sbom)

	require.NoError(t, err)
	assert.NotContains(t, string(got), testSecret)
	assert.JSONEq(t, `{
		"bomFormat": "CycloneDX",
		"version": 1,
		"metadata": {"component": {"name": "root", "purl": "pkg:pypi/root@1.0?download_url=https://feed.example/root.whl"}},
		"components": [
			{
				"name": "pkg",
				"externalReferences": [
					{"type": "distribution", "url": "https://feed.example/pkg.whl", "hashes": [{"alg": "SHA-256", "content": "abc"}]}
				]
			},
			{"name": "bad"},
			{"name": "none", "externalReferences": null},
			null
		]
	}`, string(got))
}

// Only URLs change: other values keep their bytes, so the converter sees the
// export as uv wrote it.
func TestRedactExportURLs_KeepsOtherValues(t *testing.T) {
	sbom := Sbom(`{"serialNumber":"urn:uuid:1","version":12345678901234567890,` +
		`"components":[{"name":"a<b&c","properties":[{"name":"uv:package:marker","value":"python_version < '3.10'"}]}]}`)

	got, err := redactExportURLs(sbom)

	require.NoError(t, err)
	assert.Contains(t, string(got), `12345678901234567890`)
	assert.Contains(t, string(got), `"a<b&c"`)
	assert.Contains(t, string(got), `"python_version < '3.10'"`)

	var doc map[string]any
	require.NoError(t, json.Unmarshal(got, &doc))
}

// encoding/json, and so the converter, matches field names in any case.
func TestRedactExportURLs_MatchesFieldNamesInAnyCase(t *testing.T) {
	sbom := Sbom(`{"components":[{
		"Purl": "pkg:pypi/a@1?download_url=https://` + encodedUserTok + `feed.example/a.whl",
		"ExternalReferences": [{"URL": "https://user:` + testSecret + `@feed.example/a.whl?t=` + testSecret + `"}]
	}]}`)

	got, err := redactExportURLs(sbom)

	require.NoError(t, err)
	assert.JSONEq(t, `{"components":[{
		"Purl": "pkg:pypi/a@1?download_url=https://feed.example/a.whl",
		"ExternalReferences": [{"URL": "https://feed.example/a.whl"}]
	}]}`, string(got))
}

func TestRedactExportURLs_UnreadableExport(t *testing.T) {
	for name, sbom := range map[string]Sbom{
		"not JSON":                Sbom("{"),
		"components not an array": Sbom(`{"components":"x"}`),
		"component not an object": Sbom(`{"components":["x"]}`),
		"metadata not an object":  Sbom(`{"metadata":"x"}`),
		"purl not a string":       Sbom(`{"components":[{"purl":7}]}`),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := redactExportURLs(sbom)
			assert.Error(t, err)
		})
	}
}

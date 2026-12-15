package uv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/snyk/error-catalog-golang-public/opensource/ecosystems"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/componentmetadata"
)

// urlQualifiers are the purl qualifiers uv fills with a package's source URL,
// verbatim from uv.lock: credentials and query tokens included.
var urlQualifiers = map[string]bool{
	"download_url":   true,
	"vcs_url":        true,
	"repository_url": true,
}

// redactExportURLs strips credentials, query string and fragment from every
// URL in a uv export, by componentmetadata.SanitizeURL's rule, before the
// export is sent to the Snyk API. A URL that rule rejects is dropped rather
// than sent. Fields other than purl and externalReferences pass through
// byte for byte.
func redactExportURLs(sbom Sbom) (Sbom, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(sbom, &doc); err != nil {
		return nil, unprocessableExport(err)
	}
	if raw, ok := doc["metadata"]; ok {
		redacted, err := redactMetadata(raw)
		if err != nil {
			return nil, err
		}
		doc["metadata"] = redacted
	}
	if raw, ok := doc["components"]; ok {
		redacted, err := redactComponents(raw)
		if err != nil {
			return nil, err
		}
		doc["components"] = redacted
	}
	out, err := marshalExport(doc)
	return Sbom(out), err
}

func redactMetadata(raw json.RawMessage) (json.RawMessage, error) {
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return nil, unprocessableExport(err)
	}
	component, ok := metadata["component"]
	if !ok {
		return raw, nil
	}
	redacted, err := redactComponent(component)
	if err != nil {
		return nil, err
	}
	metadata["component"] = redacted
	return marshalExport(metadata)
}

func redactComponents(raw json.RawMessage) (json.RawMessage, error) {
	var components []json.RawMessage
	if err := json.Unmarshal(raw, &components); err != nil {
		return nil, unprocessableExport(err)
	}
	if components == nil {
		return raw, nil
	}
	for i, component := range components {
		redacted, err := redactComponent(component)
		if err != nil {
			return nil, err
		}
		components[i] = redacted
	}
	return marshalExport(components)
}

// redactComponent redacts one component's purl and distribution URLs. An
// external reference it cannot read is dropped, not sent, and does not fail
// the scan: the labels tolerate malformed references too. A null component is
// returned as it is.
func redactComponent(raw json.RawMessage) (json.RawMessage, error) {
	var component map[string]json.RawMessage
	if err := json.Unmarshal(raw, &component); err != nil {
		return nil, unprocessableExport(err)
	}
	if component == nil {
		return raw, nil
	}
	for _, key := range fieldKeys(component, "purl") {
		// Not dropped: the converter takes a component without a purl for a
		// workspace member. It rejects a purl that is not a string anyway.
		var purl string
		if err := json.Unmarshal(component[key], &purl); err != nil {
			return nil, unprocessableExport(err)
		}
		redacted, err := marshalExport(redactPurl(purl))
		if err != nil {
			return nil, err
		}
		component[key] = redacted
	}
	for _, key := range fieldKeys(component, "externalReferences") {
		var refs []json.RawMessage
		if err := json.Unmarshal(component[key], &refs); err != nil {
			delete(component, key)
			continue
		}
		if refs == nil {
			continue
		}
		redacted, err := redactReferences(refs)
		if err != nil {
			return nil, err
		}
		component[key] = redacted
	}
	return marshalExport(component)
}

// redactReferences sanitizes each external reference's URL. A reference that
// cannot be read, or whose URL SanitizeURL rejects, is dropped.
func redactReferences(refs []json.RawMessage) (json.RawMessage, error) {
	kept := make([]json.RawMessage, 0, len(refs))
	for _, rawRef := range refs {
		var ref map[string]json.RawMessage
		if err := json.Unmarshal(rawRef, &ref); err != nil || ref == nil {
			continue
		}
		keep, err := redactReferenceURLs(ref)
		if err != nil {
			return nil, err
		}
		if !keep {
			continue
		}
		redacted, err := marshalExport(ref)
		if err != nil {
			return nil, err
		}
		kept = append(kept, redacted)
	}
	return marshalExport(kept)
}

// redactReferenceURLs sanitizes a reference's URL in place. It reports false
// when the URL cannot be read or SanitizeURL rejects it.
func redactReferenceURLs(ref map[string]json.RawMessage) (bool, error) {
	for _, key := range fieldKeys(ref, "url") {
		var refURL string
		readable := json.Unmarshal(ref[key], &refURL) == nil
		clean, ok := componentmetadata.SanitizeURL(refURL)
		if !readable || !ok {
			return false, nil
		}
		redacted, err := marshalExport(clean)
		if err != nil {
			return false, err
		}
		ref[key] = redacted
	}
	return true, nil
}

// fieldKeys returns, sorted, every key that encoding/json would decode into
// a field of this name: it matches field names case-insensitively, and so
// does the converter.
func fieldKeys(object map[string]json.RawMessage, name string) []string {
	var keys []string
	for key := range object {
		if strings.EqualFold(key, name) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

// redactPurl sanitizes the URL qualifiers of a uv purl and drops any it
// cannot sanitize. uv percent-encodes '=' but not '&' in qualifier values, so
// a piece without a raw '=' belongs to the value before it.
func redactPurl(purl string) string {
	head, qualifiers, found := strings.Cut(purl, "?")
	if !found {
		return purl
	}
	subpath := ""
	if i := strings.IndexByte(qualifiers, '#'); i >= 0 {
		qualifiers, subpath = qualifiers[:i], qualifiers[i:]
	}
	var pieces []string
	for _, piece := range strings.Split(qualifiers, "&") {
		if !strings.Contains(piece, "=") && len(pieces) > 0 {
			pieces[len(pieces)-1] += "&" + piece
			continue
		}
		pieces = append(pieces, piece)
	}
	kept := make([]string, 0, len(pieces))
	for _, piece := range pieces {
		key, value, _ := strings.Cut(piece, "=")
		// A purl parser unescapes the key too: download%5Furl is download_url.
		name, err := url.QueryUnescape(key)
		if err != nil || !urlQualifiers[strings.ToLower(name)] {
			kept = append(kept, piece)
			continue
		}
		decoded, err := url.PathUnescape(value)
		if err != nil {
			continue
		}
		clean, ok := componentmetadata.SanitizeURL(decoded)
		if !ok {
			continue
		}
		kept = append(kept, key+"="+encodePurlValue(clean))
	}
	if len(kept) == 0 {
		return head + subpath
	}
	return head + "?" + strings.Join(kept, "&") + subpath
}

// purlReserved is the set uv percent-encodes in qualifier values, plus '&',
// so that a sanitized value cannot split into two qualifiers.
const purlReserved = " \"#%<>`?{};=+@\\[]^|&"

func encodePurlValue(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c >= 0x7f || strings.IndexByte(purlReserved, c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// marshalExport encodes without HTML escaping, so that unchanged strings keep
// their bytes.
func marshalExport(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encoding the uv export: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func unprocessableExport(err error) error {
	return ecosystems.NewUnprocessableFileError(
		fmt.Sprintf("Failed to redact URLs in the uv export: %v", err),
		snyk_errors.WithCause(err),
	)
}

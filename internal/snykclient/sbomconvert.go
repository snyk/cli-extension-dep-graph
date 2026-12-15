package snykclient

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/snyk/cli-extension-dep-graph/v2/pkg/ecosystems/logger"
)

const (
	sbomConvertAPIVersion = "2025-03-06"
	MIMETypeOctetStream   = "application/octet-stream"
	ContentTypeHeader     = "Content-Type"
	ContentEncodingHeader = "Content-Encoding"
)

func (t *SnykClient) SBOMConvert(
	ctx context.Context,
	log logger.Logger,
	sbom io.Reader,
	remoteRepoURL string,
	forceSingleGraph bool,
) ([]*ScanResult, []*ConversionWarning, error) {
	u, err := buildSBOMConvertAPIURL(t.apiBaseURL, sbomConvertAPIVersion, t.orgID, remoteRepoURL, forceSingleGraph)
	if err != nil {
		log.Error(ctx, "Failed to build SBOM convert API URL", logger.Err(err))
		return nil, nil, NewSCAError(err)
	}

	body := bytes.NewBuffer(nil)
	writer := gzip.NewWriter(body)
	_, err = io.Copy(writer, sbom)
	if err != nil {
		log.Error(ctx, "Failed to compress SBOM content", logger.Err(err))
		return nil, nil, NewSCAError(err)
	}
	err = writer.Close()
	if err != nil {
		log.Error(ctx, "Failed to close gzip writer", logger.Err(err))
		return nil, nil, NewSCAError(err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		u.String(),
		body,
	)
	if err != nil {
		log.Error(ctx, "Failed to create HTTP request for SBOM conversion", logger.Err(err))
		return nil, nil, NewSCAError(err)
	}

	req.Header.Set(ContentTypeHeader, MIMETypeOctetStream)
	req.Header.Set(ContentEncodingHeader, "gzip")

	resp, err := t.client.Do(req)
	if err != nil {
		log.Error(ctx, "Failed to execute HTTP request for SBOM conversion", logger.Err(err))
		return nil, nil, NewSCAError(err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode > 399 && resp.StatusCode < 500 {
		reqErr := errorWithRequestID("request to analyze SBOM document was rejected", resp)
		log.Error(ctx, "Request to analyze SBOM document was rejected", logger.Err(reqErr))
		return nil, nil, NewSCAError(reqErr)
	}

	if resp.StatusCode > 499 {
		reqErr := errorWithRequestID("analysis of SBOM document failed due to error", resp)
		log.Error(ctx, "Analysis of SBOM document failed due to error", logger.Err(reqErr))
		return nil, nil, NewSCAError(reqErr)
	}

	var convertResp SBOMConvertResponse
	err = json.NewDecoder(resp.Body).Decode(&convertResp)
	if err != nil {
		log.Error(ctx, "Failed to decode SBOM conversion response", logger.Err(err))
		return nil, nil, NewSCAError(err)
	}

	return convertResp.ScanResults, convertResp.ConversionWarning, nil
}

func buildSBOMConvertAPIURL(apiBaseURL, apiVersion, orgID, remoteRepoURL string, forceSingleGraph bool) (*url.URL, error) {
	u, err := url.Parse(apiBaseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse API base URL: %w", err)
	}

	u = u.JoinPath("hidden", "orgs", url.PathEscape(orgID), "sboms", "convert")

	query := url.Values{
		"version":         []string{apiVersion},
		"remote_repo_url": []string{remoteRepoURL},
	}
	if forceSingleGraph {
		query.Set("force_single_graph", "true")
	}
	u.RawQuery = query.Encode()

	return u, nil
}

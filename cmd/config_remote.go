package cmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const maxRemoteConfigSize = 10 * 1024 * 1024

func isRemoteConfigLocation(location string) bool {
	parsedURL, err := url.Parse(location)
	return err == nil && (parsedURL.Scheme == "https" || parsedURL.Scheme == "http")
}

func readRemoteConfig(configURL string) ([]byte, error) {
	return readRemoteConfigWithClient(rootCmd.Context(), configURL, nil)
}

func readRemoteConfigWithClient(ctx context.Context, configURL string, client *http.Client) ([]byte, error) {
	parsedURL, err := url.Parse(configURL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" {
		return nil, fmt.Errorf("remote config location must be a valid HTTPS URL")
	}

	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("remote config redirected to non-HTTPS URL")
		}
		if len(via) >= 10 {
			return fmt.Errorf("remote config redirected too many times")
		}
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, configURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create remote config request: %w", err)
	}

	resp, err := clientCopy.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to download remote config: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to download remote config: %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read remote config: %w", err)
	}
	if len(body) > maxRemoteConfigSize {
		return nil, fmt.Errorf("remote config exceeds %d bytes", maxRemoteConfigSize)
	}
	return body, nil
}

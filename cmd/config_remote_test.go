package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadRemoteConfig(t *testing.T) {
	want := []byte("title = \"remote config\"\n")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(want)
	}))
	defer server.Close()

	got, err := readRemoteConfigWithClient(context.Background(), server.URL, server.Client())
	if err != nil {
		t.Fatalf("readRemoteConfig() error = %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("readRemoteConfig() = %q, want %q", got, want)
	}
}

func TestReadRemoteConfigRejectsHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	if _, err := readRemoteConfigWithClient(context.Background(), server.URL, server.Client()); err == nil {
		t.Fatal("readRemoteConfig() expected an error for an HTTP URL")
	}
}

func TestReadRemoteConfigRejectsHTTPRedirect(t *testing.T) {
	plainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plainServer.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainServer.URL, http.StatusFound)
	}))
	defer server.Close()

	if _, err := readRemoteConfigWithClient(context.Background(), server.URL, server.Client()); err == nil {
		t.Fatal("readRemoteConfig() expected an error for a redirect to HTTP")
	}
}

func TestReadRemoteConfigRejectsFailureStatus(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()

	if _, err := readRemoteConfigWithClient(context.Background(), server.URL, server.Client()); err == nil {
		t.Fatal("readRemoteConfig() expected an error for a non-200 response")
	}
}

func TestReadRemoteConfigRejectsOversizedConfig(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, maxRemoteConfigSize+1))
	}))
	defer server.Close()

	_, err := readRemoteConfigWithClient(context.Background(), server.URL, server.Client())
	if err == nil {
		t.Fatal("readRemoteConfig() expected an error for an oversized config")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("%d bytes", maxRemoteConfigSize)) {
		t.Fatalf("readRemoteConfig() error = %v, want size error", err)
	}
}

func TestIsRemoteConfigLocation(t *testing.T) {
	for _, location := range []string{"https://example.com/gitleaks.toml", "http://example.com/gitleaks.toml"} {
		if !isRemoteConfigLocation(location) {
			t.Errorf("isRemoteConfigLocation(%q) = false, want true", location)
		}
	}
	for _, location := range []string{"gitleaks.toml", "/tmp/gitleaks.toml", ""} {
		if isRemoteConfigLocation(location) {
			t.Errorf("isRemoteConfigLocation(%q) = true, want false", location)
		}
	}
}

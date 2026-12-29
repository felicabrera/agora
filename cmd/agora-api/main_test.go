package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/felicabrera/agora/internal/version"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(routes(slog.New(slog.NewTextHandler(io.Discard, nil)), nil))
	t.Cleanup(srv.Close)
	return srv
}

// response is what a test reads from an answer, taken once the body is closed.
type response struct {
	status int
	header http.Header
	body   []byte
}

func do(t *testing.T, method, url string) response {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: body}
}

// TestHealthFollowsTheContract checks both health paths against the contract in
// docs/health.md: exactly status, component, version and commit, and never the
// Go version.
func TestHealthFollowsTheContract(t *testing.T) {
	srv := newTestServer(t)
	build := version.Read()
	want := map[string]string{
		"status":    "ok",
		"component": "backend",
		"version":   build.Version,
		"commit":    build.Public(),
	}

	for _, path := range []string{"/v1/health", "/health"} {
		t.Run(path, func(t *testing.T) {
			r := do(t, http.MethodGet, srv.URL+path)
			if r.status != http.StatusOK {
				t.Fatalf("status %d, want 200", r.status)
			}
			if ct := r.header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q, want application/json; charset=utf-8", ct)
			}
			if cc := r.header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", cc)
			}
			if strings.Contains(string(r.body), runtime.Version()) {
				t.Fatalf("health response %q leaks the Go version", r.body)
			}

			var got map[string]string
			if err := json.Unmarshal(r.body, &got); err != nil {
				t.Fatalf("health response %q is not a JSON object of strings: %v", r.body, err)
			}
			if len(got) != len(want) {
				t.Fatalf("health response = %v, want exactly %v", got, want)
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("health %s = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

// TestUnknownPathsAreNotFound checks that a path or method the API does not
// serve is a JSON 404, not a 200 that looks like a working endpoint.
func TestUnknownPathsAreNotFound(t *testing.T) {
	srv := newTestServer(t)
	cases := []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/v1/nothing"},
		{http.MethodGet, "/v2/health"},
		{http.MethodGet, "/health/extra"},
		{http.MethodGet, "/api/v1/health"},
		{http.MethodPost, "/v1/health"},
		// Unclean paths, which ServeMux would otherwise redirect.
		{http.MethodGet, "//health"},
		{http.MethodGet, "/v1/../health"},
		{http.MethodGet, "/v1/./health"},
		{http.MethodGet, "/health/"},
		{http.MethodPost, "//v1/health"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := do(t, tc.method, srv.URL+tc.path)
			if r.status != http.StatusNotFound {
				t.Fatalf("status %d, want 404 (body %q)", r.status, r.body)
			}
			var got map[string]string
			if err := json.Unmarshal(r.body, &got); err != nil {
				t.Fatalf("404 body %q is not JSON: %v", r.body, err)
			}
			if got["error"] != "not_found" || len(got) != 1 {
				t.Fatalf("404 body = %v, want {\"error\":\"not_found\"}", got)
			}
		})
	}
}

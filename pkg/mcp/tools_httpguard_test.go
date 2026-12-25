package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestFuzz_BlocksOutOfScopeLogoutPath_F03(t *testing.T) {
	var logoutHits atomic.Int32
	var healthHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logout":
			logoutHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/health":
			healthHits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	root := t.TempDir()
	scopeYAML := `
targets:
  - "127.0.0.1"
out_of_scope:
  - "*/logout"
`
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wl.txt"), []byte("health\nlogout\n"), 0644); err != nil {
		t.Fatal(err)
	}

	mcpSrv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := mcpSrv.handleFuzzEndpoints(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_fuzz_endpoints",
			Arguments: map[string]any{
				"target_url":   srv.URL,
				"target_slug":  "fuzz_scope",
				"wordlist":     "wl.txt",
				"status_codes": "200",
				"prefer_ffuf":  false,
				"rate_limit":   float64(25),
				"format":       "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleFuzzEndpoints failed: err=%v res=%v", err, res)
	}

	if hits := logoutHits.Load(); hits != 0 {
		t.Fatalf("F-03 regression: /logout was hit %d time(s) despite out_of_scope: [\"*/logout\"]", hits)
	}
	if hits := healthHits.Load(); hits == 0 {
		t.Fatalf("expected /health to be hit at least once")
	}
}

func TestFuzz_RespectsMaxRequestsBudget_F11(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	root := t.TempDir()
	scopeYAML := `
targets:
  - "127.0.0.1"
max_requests: 3
`
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wl.txt"), []byte("a\nb\nc\nd\ne\nf\ng\nh\n"), 0644); err != nil {
		t.Fatal(err)
	}

	mcpSrv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = mcpSrv.handleFuzzEndpoints(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_fuzz_endpoints",
			Arguments: map[string]any{
				"target_url":  srv.URL,
				"target_slug": "budget_fuzz",
				"wordlist":    "wl.txt",
				"prefer_ffuf": false,
				"rate_limit":  float64(25),
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}

	if got := hits.Load(); got > 3 {
		t.Fatalf("F-11 regression: fuzz sent %d requests exceeding max_requests=3", got)
	}
}

func TestHTTPRequest_EnforcesRestrictedDestructiveActions_F05(t *testing.T) {
	var delHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			delHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	root := t.TempDir()
	scopeYAML := `
targets:
  - "127.0.0.1"
restricted:
  destructive_actions: true
`
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}

	mcpSrv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := mcpSrv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         srv.URL + "/api/items/1",
				"method":      "DELETE",
				"target_slug": "rest_test",
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("F-05 regression: DELETE must be blocked when restricted.destructive_actions=true")
	}
	if delHits.Load() != 0 {
		t.Fatalf("F-05 regression: server received DELETE request")
	}
}

func TestNuclei_SupportsAuthProfileAndHeaders_F13(t *testing.T) {
	root := t.TempDir()
	scopeYAML := `
targets:
  - "127.0.0.1"
testing_accounts:
  - role: "user_a"
    username: "alice"
    token_env: "CYBERMES_TEST_NUCLEI_TOKEN"
`
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}

	mcpSrv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	tool, ok := mcpSrv.MCPServer().ListTools()["cybermes_nuclei_scan"]
	if !ok {
		t.Fatalf("cybermes_nuclei_scan not registered")
	}
	for _, prop := range []string{"headers", "cookies", "auth_profile"} {
		if _, exists := tool.Tool.InputSchema.Properties[prop]; !exists {
			t.Errorf("F-13 regression: cybermes_nuclei_scan missing parameter %q", prop)
		}
	}

	// Missing env var for auth_profile must return Auth Profile Error before running nuclei
	res, err := mcpSrv.handleNucleiScan(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_nuclei_scan",
			Arguments: map[string]any{
				"target_url":   "http://127.0.0.1:9",
				"target_slug":  "nuc_auth",
				"auth_profile": "user_a",
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Errorf("expected error when auth_profile token_env is unset")
	}
}

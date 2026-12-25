package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestJsMine_MinesBundleAndFollowsSourceMap(t *testing.T) {
	fakeStripeKey := "sk_" + "live_" + "51H8xYzABCDEFGHijklmnopQR"
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`var c={fetch("/api/internal/v2/export")};var k="AKIAIOSFODNN7EXAMPLE";
//# sourceMappingURL=app.js.map`))
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":3,"sources":["../src/config.ts"],"sourcesContent":["export const KEY='` + fakeStripeKey + `'"]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := s.handleJsMine(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_js_mine",
			Arguments: map[string]any{
				"url":         srv.URL + "/static/app.js",
				"target_slug": "js_acme",
				"format":      "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleJsMine failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Endpoints []struct {
			Path string `json:"path"`
		} `json:"endpoints"`
		Secrets []struct {
			Pattern string `json:"pattern"`
		} `json:"secrets"`
		SourceMaps []struct {
			Sources []string `json:"sources"`
			Secrets []struct {
				Pattern string `json:"pattern"`
			} `json:"secrets"`
		} `json:"source_maps_parsed"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if len(out.Endpoints) != 1 || out.Endpoints[0].Path != "/api/internal/v2/export" {
		t.Errorf("expected /api/internal/v2/export, got %+v", out.Endpoints)
	}
	if len(out.Secrets) != 1 || out.Secrets[0].Pattern != "AWS_ACCESS_KEY" {
		t.Errorf("expected AWS_ACCESS_KEY from bundle, got %+v", out.Secrets)
	}
	if len(out.SourceMaps) != 1 || len(out.SourceMaps[0].Secrets) == 0 {
		t.Errorf("expected parsed source map with a secret, got %+v", out.SourceMaps)
	}
	if out.SavedPath == "" {
		t.Fatal("expected saved_path")
	}
	if !strings.Contains(out.SavedPath, "recon/js_acme/js_mine.json") {
		t.Errorf("unexpected artifact path %q", out.SavedPath)
	}
	// Secrets in MCP response must be masked to prevent context leak.
	if strings.Contains(txt.Text, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("expected bundle secret to be masked in MCP response")
	}
	if strings.Contains(txt.Text, fakeStripeKey) {
		t.Errorf("expected source map secret to be masked in MCP response")
	}
}

func TestJsMine_ScopeGuardBlocksOutOfScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleJsMine(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_js_mine",
			Arguments: map[string]any{
				"url":         "http://evil.example.com/app.js",
				"target_slug": "js_acme",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope URL to be rejected, got %+v", res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	if !strings.Contains(txt.Text, "Scope Guard Violation") {
		t.Errorf("expected Scope Guard Violation, got: %s", txt.Text)
	}
}

// U-04: the js_mine artifact is itself a scannable source, so a caller can re-scan
// or scan a freshly mined bundle without new code.
func TestScanSecrets_ReadsJsMineArtifact(t *testing.T) {
	root := t.TempDir()
	mineDir := filepath.Join(root, "recon", "js_acme")
	if err := os.MkdirAll(mineDir, 0755); err != nil {
		t.Fatal(err)
	}
	artifact := `{"source":"https://acme.test/app.js","secrets":[{"pattern":"AWS_ACCESS_KEY","severity":"critical","category":"aws","match":"AKIAIOSFODNN7EXAMPLE","line":1}]}`
	if err := os.WriteFile(filepath.Join(mineDir, "js_mine.json"), []byte(artifact), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleScanSecrets(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_scan_secrets",
		Arguments: map[string]any{
			"path":   "recon/js_acme/js_mine.json",
			"format": "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("handleScanSecrets failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	if !strings.Contains(txt.Text, "AWS_ACCESS_KEY") {
		t.Errorf("expected the AWS key recorded by js_mine to be re-detected, got:\n%s", txt.Text)
	}
}

func TestJsMine_NoiseProfileOffBlocksHTTPFetch(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`fetch("/api/secret")`))
	}))
	defer srv.Close()

	root := t.TempDir()
	scopeYAML := "targets:\n  - \"127.0.0.1\"\nnoise_profile: \"off\"\n"
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleJsMine(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_js_mine",
			Arguments: map[string]any{
				"url":         srv.URL + "/app.js",
				"target_slug": "js_off",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected noise_profile=off to block HTTP fetch")
	}
	if hits != 0 {
		t.Errorf("expected 0 HTTP hits when noise_profile=off, got %d", hits)
	}
}

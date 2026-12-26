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

func TestCorsTest_ConfirmsReflectedOriginAndSavesArtifact(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("api data"))
	}))
	defer srv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleCorsTest(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_cors_test",
		Arguments: map[string]any{
			"target_slug": "cors_acme",
			"url":         srv.URL + "/api",
			"format":      "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("handleCorsTest failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Confirmed bool `json:"confirmed"`
		Findings  []struct {
			Risk     string `json:"risk"`
			Strength string `json:"strength"`
		} `json:"findings"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if !out.Confirmed {
		t.Fatalf("reflected arbitrary origin with credentials must confirm, got %+v", out)
	}
	if out.SavedPath == "" || !strings.Contains(out.SavedPath, "recon/cors_acme/") {
		t.Errorf("expected artifact under recon/cors_acme, got %q", out.SavedPath)
	}
}

func TestCorsTest_StrictPolicyIsNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://trusted.acme.test")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleCorsTest(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_cors_test",
		Arguments: map[string]any{
			"target_slug": "cors_acme",
			"url":         srv.URL + "/api",
			"format":      "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("unexpected failure: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	if strings.Contains(txt.Text, `"confirmed": true`) {
		t.Errorf("a fixed trusted origin must not confirm, got:\n%s", txt.Text)
	}
}

func TestCorsTest_ScopeGuardBlocksOutOfScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleCorsTest(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_cors_test",
		Arguments: map[string]any{
			"target_slug": "cors_acme",
			"url":         "http://evil.example.com/api",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope target to be rejected, got %+v", res)
	}
}

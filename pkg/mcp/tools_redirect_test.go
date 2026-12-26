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

func TestOpenRedirect_ConfirmsCanaryRedirectAndSavesArtifact(t *testing.T) {
	// Vulnerable: blindly redirects to any absolute URL in ?next=
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("next")
		if target != "" {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("login page"))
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
	res, err := s.handleOpenRedirect(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_open_redirect",
		Arguments: map[string]any{
			"target_slug": "redir_acme",
			"url":         srv.URL + "/login",
			"params":      []any{"next", "url"},
			"format":      "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("handleOpenRedirect failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Confirmed bool `json:"confirmed"`
		Findings  []struct {
			Param string `json:"param"`
			Kind  string `json:"kind"`
		} `json:"findings"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if !out.Confirmed || len(out.Findings) == 0 {
		t.Fatalf("expected confirmed open redirect, got %+v", out)
	}
	if out.Findings[0].Param != "next" {
		t.Errorf("expected param next, got %+v", out.Findings[0])
	}
	if out.SavedPath == "" || !strings.Contains(out.SavedPath, "recon/redir_acme/") {
		t.Errorf("expected artifact under recon/redir_acme, got %q", out.SavedPath)
	}
}

func TestOpenRedirect_SafeServerNotConfirmed(t *testing.T) {
	// Safe: only redirects to an allow-listed internal path
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("next")
		if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("login page"))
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
	res, err := s.handleOpenRedirect(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_open_redirect",
		Arguments: map[string]any{
			"target_slug": "redir_acme",
			"url":         srv.URL + "/login",
			"params":      []any{"next"},
			"format":      "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("unexpected failure: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	if strings.Contains(txt.Text, `"confirmed": true`) {
		t.Errorf("internal-only redirect must not confirm, got:\n%s", txt.Text)
	}
}

func TestOpenRedirect_ScopeGuardBlocksOutOfScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleOpenRedirect(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_open_redirect",
		Arguments: map[string]any{
			"target_slug": "redir_acme",
			"url":         "http://evil.example.com/login",
			"params":      []any{"next"},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope target to be rejected, got %+v", res)
	}
}

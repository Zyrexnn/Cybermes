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

func TestProbeSaveRaw(t *testing.T) {
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Debug-Id", "probe-12345")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><head><title>Raw Probe Test</title></head><body>SECRET_MARKER_BODY_XYZ</body></html>"))
	}))
	defer mockServer.Close()

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// Default save_raw should be true
	res, err := srv.handleHttpProbe(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_probe",
			Arguments: map[string]any{
				"target_url":   mockServer.URL + "/check",
				"target_slug":  "probe_acme",
				"prefer_httpx": false,
				"format":       "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleHttpProbe failed: err=%v res=%v", err, res)
	}

	text, _ := mcp.AsTextContent(res.Content[0])
	var parsed struct {
		StatusCode int    `json:"status_code"`
		RawPath    string `json:"raw_path"`
	}
	if err := json.Unmarshal([]byte(text.Text), &parsed); err != nil {
		t.Fatalf("failed to parse probe json: %v", err)
	}
	if parsed.StatusCode != 200 {
		t.Errorf("expected status 200, got %d", parsed.StatusCode)
	}
	if parsed.RawPath == "" || !strings.HasPrefix(parsed.RawPath, "recon/probe_acme/") {
		t.Fatalf("expected raw_path under recon/probe_acme/, got %q", parsed.RawPath)
	}

	rawBytes, err := os.ReadFile(filepath.Join(tmpDir, filepath.FromSlash(parsed.RawPath)))
	if err != nil {
		t.Fatalf("failed to read saved raw probe file: %v", err)
	}
	rawStr := string(rawBytes)
	if !strings.Contains(rawStr, "GET /check") || !strings.Contains(rawStr, "200 OK") || !strings.Contains(rawStr, "X-Debug-Id: probe-12345") || !strings.Contains(rawStr, "SECRET_MARKER_BODY_XYZ") {
		t.Errorf("saved raw probe missing expected request/headers/body content:\n%s", rawStr)
	}
}

func TestSecretsRawLocalAndMaskedMCP(t *testing.T) {
	tmpDir := t.TempDir()
	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// Synthetic dummy GitHub PAT (safe test fixture)
	dummyKey := "ghp_0123456789abcdef0123456789abcdef0123"
	content := "github_token = " + dummyKey + "\n"

	res, err := srv.handleScanSecrets(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_scan_secrets",
			Arguments: map[string]any{
				"content":     content,
				"target_slug": "sec_acme",
				"format":      "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleScanSecrets failed: err=%v res=%v", err, res)
	}

	text, _ := mcp.AsTextContent(res.Content[0])
	// MCP output MUST be masked by default (must NOT contain full raw dummyKey)
	if strings.Contains(text.Text, dummyKey) {
		t.Errorf("expected MCP output to mask secret by default, but found raw secret in output: %s", text.Text)
	}

	var parsed struct {
		SavedPath string `json:"saved_path"`
		Findings  []struct {
			Match string `json:"match"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(text.Text), &parsed); err != nil {
		t.Fatalf("failed to parse secrets JSON: %v", err)
	}
	if parsed.SavedPath != "recon/sec_acme/secrets.json" {
		t.Fatalf("expected saved_path='recon/sec_acme/secrets.json', got %q", parsed.SavedPath)
	}

	// Local file on disk MUST contain unmasked secret and have mode 0600
	localFile := filepath.Join(tmpDir, filepath.FromSlash(parsed.SavedPath))
	fi, err := os.Stat(localFile)
	if err != nil {
		t.Fatalf("expected local raw secrets file to exist: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("expected local secrets file mode 0600, got %o", fi.Mode().Perm())
	}
	rawBytes, err := os.ReadFile(localFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawBytes), dummyKey) {
		t.Errorf("expected local secrets.json to contain unmasked secret for local PoC validation")
	}
}

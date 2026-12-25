package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestExportCurl_RedactedPlaceholderAndNoSecretLeak(t *testing.T) {
	// Set a dummy secret in env to prove cybermes_export_curl NEVER expands or leaks it.
	const dummySecret = "dummy-super-secret-token-never-leak-999"
	t.Setenv("USER_A_TOKEN", dummySecret)

	tmpDir := t.TempDir()
	artRel := "recon/acme/http_post_item.txt"
	artAbs := filepath.Join(tmpDir, filepath.FromSlash(artRel))
	if err := os.MkdirAll(filepath.Dir(artAbs), 0755); err != nil {
		t.Fatal(err)
	}

	rawArtifact := "POST /api/items HTTP/1.1\n" +
		"Host: api.acme.local\n" +
		"Authorization: [REDACTED:USER_A_TOKEN]\n" +
		"Content-Type: application/json\n" +
		"Cookie: session=raw-cookie-should-never-leak\n" +
		"\n" +
		"{\"name\":\"widget\",\"note\":\"o'reilly\"}\n" +
		"\n--- RESPONSE ---\n" +
		"HTTP/1.1 201 Created\n\n{\"id\":1}\n"

	if err := os.WriteFile(artAbs, []byte(rawArtifact), 0600); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.MCPServer().ListTools()["cybermes_export_curl"]; !ok {
		t.Fatalf("expected cybermes_export_curl to be registered")
	}

	ctx := context.Background()
	res, err := srv.handleExportCurl(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_export_curl",
			Arguments: map[string]any{
				"artifact_path": artRel,
				"format":        "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleExportCurl failed: err=%v res=%v", err, res)
	}

	txt, _ := mcp.AsTextContent(res.Content[0])
	var out exportCurlResponse
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("decode export_curl json: %v", err)
	}

	if !strings.Contains(out.CurlCommand, "curl -X POST") {
		t.Errorf("expected 'curl -X POST' in command, got: %s", out.CurlCommand)
	}
	if !strings.Contains(out.CurlCommand, "https://api.acme.local/api/items") {
		t.Errorf("expected target URL in command, got: %s", out.CurlCommand)
	}
	if !strings.Contains(out.CurlCommand, "Authorization: Bearer $USER_A_TOKEN") {
		t.Errorf("expected Authorization placeholder '$USER_A_TOKEN', got: %s", out.CurlCommand)
	}
	if !strings.Contains(out.CurlCommand, "--data") {
		t.Errorf("expected --data flag for POST body, got: %s", out.CurlCommand)
	}
	if strings.Contains(out.CurlCommand, dummySecret) {
		t.Errorf("SECURITY VIOLATION: curl command leaked USER_A_TOKEN env secret!")
	}
	if strings.Contains(out.CurlCommand, "raw-cookie-should-never-leak") {
		t.Errorf("SECURITY VIOLATION: curl command leaked raw Cookie header!")
	}

	// Reject paths outside recon/
	for _, badPath := range []string{"../../etc/passwd", "reports/acme/SUMMARY.md", "/etc/hosts"} {
		badRes, err := srv.handleExportCurl(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_export_curl",
				Arguments: map[string]any{
					"artifact_path": badPath,
				},
			},
		})
		if err != nil {
			t.Fatalf("unexpected transport error for %s: %v", badPath, err)
		}
		if !badRes.IsError {
			t.Errorf("expected path %q outside recon/ to be rejected", badPath)
		}
	}
}

func TestOOBHelper_GeneratesUniqueCorrelationMarkersOffline(t *testing.T) {
	srv, err := NewServer(Config{RootDir: t.TempDir(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.MCPServer().ListTools()["cybermes_oob_helper"]; !ok {
		t.Fatalf("expected cybermes_oob_helper to be registered")
	}

	ctx := context.Background()
	call := func() oobHelperResponse {
		t.Helper()
		res, err := srv.handleOOBHelper(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_oob_helper",
				Arguments: map[string]any{
					"callback_url": "https://callback.example.invalid/hook",
					"label":        "avatar",
					"format":       "json",
				},
			},
		})
		if err != nil || res.IsError {
			t.Fatalf("handleOOBHelper failed: err=%v res=%v", err, res)
		}
		txt, _ := mcp.AsTextContent(res.Content[0])
		var out oobHelperResponse
		if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
			t.Fatalf("decode oob json: %v", err)
		}
		return out
	}

	r1 := call()
	r2 := call()

	if r1.Marker == "" || r1.Marker == r2.Marker {
		t.Errorf("expected unique markers per call, got %q and %q", r1.Marker, r2.Marker)
	}
	if !strings.Contains(r1.CallbackHTTP, r1.Marker) || !strings.Contains(r1.CallbackHTTP, "callback.example.invalid") {
		t.Errorf("expected CallbackHTTP containing marker & callback host, got: %+v", r1)
	}
	if !strings.Contains(r1.CallbackDNS, r1.Marker) || !strings.Contains(r1.CallbackDNS, "callback.example.invalid") {
		t.Errorf("expected CallbackDNS containing marker & callback host, got: %+v", r1)
	}
}

func TestExportCurl_RejectsMethodInjectionAndRedactsAPIKeysAndUsesDataRaw(t *testing.T) {
	tmpDir := t.TempDir()
	reconDir := filepath.Join(tmpDir, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Malicious method containing shell metacharacters MUST be rejected
	badMethodRel := "recon/acme/http_bad_method.txt"
	if err := os.WriteFile(filepath.Join(reconDir, "http_bad_method.txt"), []byte("GET;id /api HTTP/1.1\nHost: acme.local\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\nok\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 2. Artifact with X-API-Key / X-Auth-Token / Proxy-Authorization and body starting with '@'
	apiKeyRel := "recon/acme/http_apikey.txt"
	rawAPI := "POST /api/submit HTTP/1.1\nHost: acme.local\nX-API-Key: super-secret-api-key-123\nProxy-Authorization: Basic c2VjcmV0\nX-Auth-Token: secret-auth-tok\n\n@/etc/passwd\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\nok\n"
	if err := os.WriteFile(filepath.Join(reconDir, "http_apikey.txt"), []byte(rawAPI), 0600); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	badRes, err := srv.handleExportCurl(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "cybermes_export_curl",
			Arguments: map[string]any{"artifact_path": badMethodRel},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !badRes.IsError {
		t.Errorf("expected shell metacharacter HTTP method 'GET;id' to be rejected")
	}

	okRes, err := srv.handleExportCurl(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "cybermes_export_curl",
			Arguments: map[string]any{"artifact_path": apiKeyRel, "format": "json"},
		},
	})
	if err != nil || okRes.IsError {
		t.Fatalf("handleExportCurl failed: err=%v res=%v", err, okRes)
	}
	txt, _ := mcp.AsTextContent(okRes.Content[0])
	var out exportCurlResponse
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"super-secret-api-key-123", "c2VjcmV0", "secret-auth-tok"} {
		if strings.Contains(out.CurlCommand, secret) {
			t.Errorf("curl command leaked sensitive header secret %q: %s", secret, out.CurlCommand)
		}
	}
	if !strings.Contains(out.CurlCommand, "--data-raw") {
		t.Errorf("expected --data-raw to prevent curl @file reads, got: %s", out.CurlCommand)
	}
}

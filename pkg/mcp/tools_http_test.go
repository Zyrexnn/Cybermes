package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestHTTPRequest_MethodsBodyPreviewAndRawArtifact(t *testing.T) {
	largeBody := strings.Repeat("A", 200)
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/api/items":
			time.Sleep(5 * time.Millisecond)
			w.Header().Set("X-Echo-Method", r.Method)
			w.Header().Set("X-Echo-Content-Type", r.Header.Get("Content-Type"))
			w.Header().Set("X-Echo-Body", string(bodyBytes))
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(largeBody))
		case "/redirect":
			w.Header().Set("Location", "/target-location")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok:" + r.Method))
		}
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

	// Verify tool registered with destructiveHint + openWorldHint
	tool, ok := srv.MCPServer().ListTools()["cybermes_http_request"]
	if !ok {
		t.Fatalf("expected cybermes_http_request to be registered")
	}
	if tool.Tool.Annotations.DestructiveHint == nil || !*tool.Tool.Annotations.DestructiveHint {
		t.Errorf("expected destructiveHint=true on cybermes_http_request")
	}
	if tool.Tool.Annotations.OpenWorldHint == nil || !*tool.Tool.Annotations.OpenWorldHint {
		t.Errorf("expected openWorldHint=true on cybermes_http_request")
	}

	// 1. POST with JSON body + max_body_preview=50
	res, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":              mockServer.URL + "/api/items",
				"method":           "POST",
				"target_slug":      "http_acme",
				"body":             `{"name":"widget"}`,
				"body_type":        "json",
				"max_body_preview": float64(50),
				"format":           "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("POST request failed: err=%v res=%v", err, res)
	}
	text, _ := mcp.AsTextContent(res.Content[0])
	var out httpRequestResponse
	if err := json.Unmarshal([]byte(text.Text), &out); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}
	if out.StatusCode != 201 || out.Method != "POST" {
		t.Errorf("expected 201 POST, got %d %s", out.StatusCode, out.Method)
	}
	if out.Headers["X-Echo-Content-Type"] != "application/json" || out.Headers["X-Echo-Body"] != `{"name":"widget"}` {
		t.Errorf("unexpected echoed headers: %+v", out.Headers)
	}
	if out.ElapsedMs < 0 {
		t.Errorf("expected non-negative elapsed_ms, got %d", out.ElapsedMs)
	}
	if !out.BodyTruncated || len(out.BodyPreview) != 50 {
		t.Errorf("expected body truncated to 50 chars, got truncated=%v len=%d", out.BodyTruncated, len(out.BodyPreview))
	}
	if out.SavedPath == "" {
		t.Fatalf("expected non-empty saved_path")
	}
	rawBytes, err := os.ReadFile(filepath.Join(tmpDir, filepath.FromSlash(out.SavedPath)))
	if err != nil {
		t.Fatalf("failed reading saved_path: %v", err)
	}
	if !strings.Contains(string(rawBytes), largeBody) {
		t.Errorf("expected full 200-byte body saved in raw artifact")
	}

	// 2. PUT and DELETE
	for _, method := range []string{"PUT", "DELETE"} {
		r2, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_http_request",
				Arguments: map[string]any{
					"url":         mockServer.URL + "/resource/1",
					"method":      method,
					"target_slug": "http_acme",
					"format":      "json",
				},
			},
		})
		if err != nil || r2.IsError {
			t.Fatalf("%s request failed: err=%v res=%v", method, err, r2)
		}
		t2, _ := mcp.AsTextContent(r2.Content[0])
		if !strings.Contains(t2.Text, "ok:"+method) {
			t.Errorf("expected ok:%s in response, got %s", method, t2.Text)
		}
	}

	// 3. Redirect OFF by default
	redirRes, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         mockServer.URL + "/redirect",
				"target_slug": "http_acme",
				"format":      "json",
			},
		},
	})
	if err != nil || redirRes.IsError {
		t.Fatalf("redirect test failed: err=%v res=%v", err, redirRes)
	}
	rt, _ := mcp.AsTextContent(redirRes.Content[0])
	var redirOut httpRequestResponse
	if err := json.Unmarshal([]byte(rt.Text), &redirOut); err != nil {
		t.Fatal(err)
	}
	if redirOut.StatusCode != 302 || !strings.Contains(redirOut.RedirectURL, "/target-location") {
		t.Errorf("expected 302 without following redirect, got status=%d redirect=%q", redirOut.StatusCode, redirOut.RedirectURL)
	}
}

func TestHTTPRequest_AuthProfileRedactedAndBudgetAndScope(t *testing.T) {
	var seenAuth string
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("authenticated"))
	}))
	defer mockServer.Close()

	tmpDir := t.TempDir()
	slug := "auth_budget_acme"
	targetDir := filepath.Join(tmpDir, "reports", slug)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}

	scopeYAML := `
targets:
  - "127.0.0.1"
max_requests: 1
testing_accounts:
  - role: "user_a"
    username: "alice"
    token_env: "CYBERMES_HTTP_TEST_TOKEN"
`
	if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}

	secretVal := "super-secret-dummy-jwt-value-99999"
	t.Setenv("CYBERMES_HTTP_TEST_TOKEN", secretVal)

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// Request 1 succeeds, injects Authorization header, never leaks secretVal in MCP output or save_raw
	res1, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":          mockServer.URL + "/me",
				"target_slug":  slug,
				"auth_profile": "user_a",
				"format":       "json",
			},
		},
	})
	if err != nil || res1.IsError {
		t.Fatalf("request 1 failed: err=%v res=%v", err, res1)
	}
	if seenAuth != "Bearer "+secretVal {
		t.Errorf("expected server to receive Authorization header, got %q", seenAuth)
	}
	t1, _ := mcp.AsTextContent(res1.Content[0])
	if strings.Contains(t1.Text, secretVal) {
		t.Errorf("MCP response leaked raw auth_profile token!")
	}
	var out1 httpRequestResponse
	if err := json.Unmarshal([]byte(t1.Text), &out1); err != nil {
		t.Fatal(err)
	}
	rawBytes, err := os.ReadFile(filepath.Join(tmpDir, filepath.FromSlash(out1.SavedPath)))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawBytes), secretVal) {
		t.Errorf("save_raw artifact leaked raw auth_profile token!")
	}
	if !strings.Contains(string(rawBytes), "[REDACTED:CYBERMES_HTTP_TEST_TOKEN]") {
		t.Errorf("expected redacted marker in save_raw artifact, got:\n%s", string(rawBytes))
	}

	// Request 2 hits max_requests: 1 budget limit
	res2, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         mockServer.URL + "/me",
				"target_slug": slug,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res2.IsError {
		t.Errorf("expected request 2 to be blocked by max_requests=1 budget")
	}

	// Out-of-scope target is blocked before sending
	resOOS, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         "https://example.org/forbidden",
				"target_slug": slug,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resOOS.IsError {
		t.Errorf("expected out-of-scope URL to be blocked")
	}
}

func TestValidateScope_FailClosedOnMalformedYAML(t *testing.T) {
	tmpDir := t.TempDir()
	slug := "malformed_scope"
	targetDir := filepath.Join(tmpDir, "reports", slug)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte("targets: [broken\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := srv.handleValidateScope(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_validate_scope",
			Arguments: map[string]any{
				"target":      "https://example.com",
				"target_slug": slug,
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		text, _ := mcp.AsTextContent(res.Content[0])
		t.Errorf("expected handleValidateScope to return error on malformed scope.yaml, got: %s", text.Text)
	}
}

func TestHTTPRequest_RedirectOutOfScopeAndInvalidURLNoBudgetBurn(t *testing.T) {
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/escape":
			w.Header().Set("Location", "https://evil.example.org/steal")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer mockServer.Close()

	tmpDir := t.TempDir()
	slug := "redir_budget_test"
	targetDir := filepath.Join(tmpDir, "reports", slug)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := `
targets:
  - "127.0.0.1"
max_requests: 1
`
	if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// Invalid URL (no scheme/host or malformed) MUST NOT burn budget
	badRes, _ := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         "127.0.0.1/no-scheme",
				"target_slug": slug,
			},
		},
	})
	if !badRes.IsError {
		t.Fatalf("expected invalid scheme-less url to return error")
	}

	// Follow redirects to out-of-scope host must be blocked by Scope Guard (and budget is still 1/1, not already exhausted)
	escRes, _ := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":              mockServer.URL + "/escape",
				"target_slug":      slug,
				"follow_redirects": true,
			},
		},
	})
	if !escRes.IsError {
		t.Fatalf("expected out-of-scope redirect hop to be blocked")
	}
	escText, _ := mcp.AsTextContent(escRes.Content[0])
	if !strings.Contains(escText.Text, "Scope Guard") {
		t.Errorf("expected error to mention Scope Guard (not Budget Exceeded), got: %s", escText.Text)
	}
}

func TestHTTPRequest_UTF8PreviewTruncation(t *testing.T) {
	// Each 'é' is 2 UTF-8 bytes; slicing by byte offset 5 would split a multi-byte rune.
	utf8Body := strings.Repeat("é", 10)
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(utf8Body))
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

	res, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":              mockServer.URL + "/utf8",
				"target_slug":      "utf8_acme",
				"max_body_preview": float64(5),
				"format":           "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("UTF-8 request failed: err=%v res=%v", err, res)
	}
	text, _ := mcp.AsTextContent(res.Content[0])
	var out httpRequestResponse
	if err := json.Unmarshal([]byte(text.Text), &out); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}
	if !out.BodyTruncated {
		t.Errorf("expected BodyTruncated=true")
	}
	if !utf8.ValidString(out.BodyPreview) {
		t.Errorf("expected valid UTF-8 preview, got invalid bytes: %q", out.BodyPreview)
	}
	if utf8.RuneCountInString(out.BodyPreview) != 5 {
		t.Errorf("expected 5 runes in preview, got %d (%q)", utf8.RuneCountInString(out.BodyPreview), out.BodyPreview)
	}
}

func TestHTTPRequest_NoiseProfileOffBlocked(t *testing.T) {
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer mockServer.Close()

	tmpDir := t.TempDir()
	slug := "silent_acme"
	targetDir := filepath.Join(tmpDir, "reports", slug)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\nnoise_profile: off\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.handleHTTPRequest(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         mockServer.URL + "/ping",
				"target_slug": slug,
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected noise_profile=off to block active HTTP request")
	}
}


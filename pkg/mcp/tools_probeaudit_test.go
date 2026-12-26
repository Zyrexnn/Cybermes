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

// securityHeadersServer sends a response with a known set of security headers.
func securityHeadersServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'self'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Add("Set-Cookie", "session=abc; Path=/")
		h.Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
}

func TestHttpProbe_IncludesSecurityAudit(t *testing.T) {
	srv := securityHeadersServer()
	defer srv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := s.handleHttpProbe(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_probe",
			Arguments: map[string]any{
				"target_url":  srv.URL,
				"target_slug": "probe_acme",
				"format":      "json",
				"headers":     `{"Origin": "https://app.acme.test"}`,
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleHttpProbe failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		SecurityAudit struct {
			Headers struct {
				Missing []string `json:"missing"`
				Present []string `json:"present"`
			} `json:"headers"`
			Cookies []struct {
				Name         string          `json:"name"`
				FlagsMissing map[string]bool `json:"flags_missing"`
			} `json:"cookies"`
			CORS struct {
				Risk string `json:"risk"`
				Note string `json:"note"`
			} `json:"cors"`
		} `json:"security_audit"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if !containsStr(out.SecurityAudit.Headers.Missing, "X-Frame-Options") {
		t.Errorf("expected X-Frame-Options missing, got %+v", out.SecurityAudit.Headers.Missing)
	}
	if containsStr(out.SecurityAudit.Headers.Missing, "Content-Security-Policy") {
		t.Errorf("CSP is present, must not be missing: %+v", out.SecurityAudit.Headers.Missing)
	}
	if len(out.SecurityAudit.Cookies) != 1 {
		t.Fatalf("expected 1 cookie audit, got %+v", out.SecurityAudit.Cookies)
	}
	if !out.SecurityAudit.Cookies[0].FlagsMissing["HttpOnly"] || !out.SecurityAudit.Cookies[0].FlagsMissing["SameSite"] {
		t.Errorf("session cookie must lack HttpOnly and SameSite, got %+v", out.SecurityAudit.Cookies[0])
	}
	if out.SecurityAudit.CORS.Risk != "high" {
		t.Errorf("reflected origin with credentials should be high risk, got %+v", out.SecurityAudit.CORS)
	}
	if !strings.Contains(txt.Text, "security_audit") {
		t.Error("security_audit must be part of the response")
	}
}

func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

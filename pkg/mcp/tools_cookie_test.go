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

func TestCookieAudit_ToolFlagsWeakAndMissingAttributes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=9f3a7c1e5b8d42a6; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "uid=1234; Path=/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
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
	res, err := s.handleCookieAudit(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_cookie_audit",
		Arguments: map[string]any{
			"target_slug": "cookie_acme",
			"url":         srv.URL + "/login",
			"format":      "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("handleCookieAudit failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Cookies []struct {
			Name         string          `json:"name"`
			FlagsMissing map[string]bool `json:"flags_missing"`
			Token        struct {
				Weak bool `json:"weak"`
			} `json:"token"`
		} `json:"cookies"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if len(out.Cookies) != 2 {
		t.Fatalf("expected 2 cookies, got %+v", out.Cookies)
	}
	if !out.Cookies[1].FlagsMissing["HttpOnly"] || !out.Cookies[1].FlagsMissing["SameSite"] {
		t.Errorf("uid cookie must lack HttpOnly and SameSite, got %+v", out.Cookies[1])
	}
	if !out.Cookies[1].Token.Weak {
		t.Errorf("short numeric uid must be flagged weak, got %+v", out.Cookies[1].Token)
	}
	if out.Cookies[0].Token.Weak {
		t.Errorf("random session must not be weak, got %+v", out.Cookies[0].Token)
	}
	if out.SavedPath == "" || !strings.Contains(out.SavedPath, "recon/cookie_acme/") {
		t.Errorf("expected artifact under recon/cookie_acme, got %q", out.SavedPath)
	}
}

func TestCookieAudit_OfflineModeFromRawValues(t *testing.T) {
	root := t.TempDir()
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleCookieAudit(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_cookie_audit",
		Arguments: map[string]any{
			"target_slug": "cookie_acme",
			"set_cookies": []any{"session=abc; Secure; HttpOnly; SameSite=Strict"},
			"scheme":      "https",
			"format":      "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("offline audit failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	if !strings.Contains(txt.Text, `"session"`) {
		t.Errorf("expected session cookie audited offline, got:\n%s", txt.Text)
	}
	if strings.Contains(txt.Text, `"saved_path": "recon/`) {
		t.Errorf("offline mode must not write a network artifact, got:\n%s", txt.Text)
	}
}

func TestCookieAudit_RequiresURLOrSetCookies(t *testing.T) {
	root := t.TempDir()
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleCookieAudit(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name:      "cybermes_cookie_audit",
		Arguments: map[string]any{"target_slug": "cookie_acme"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected error when neither url nor set_cookies given, got %+v", res)
	}
}

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestMineParamsOnEndpoints_FindsHiddenParam(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("debug") != "" {
			_, _ = w.Write([]byte("debug console enabled"))
			return
		}
		_, _ = w.Write([]byte("page"))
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
	cfg, scopeErr := s.loadAndEnforceRequestScope(srv.URL, "cp", "GET", "reconnaissance")
	if scopeErr != nil {
		t.Fatalf("scope: %v", scopeErr)
	}
	guard := s.newHTTPGuard(cfg, "cp", "reconnaissance", 10, false)
	found, err := s.mineParamsOnEndpoints(context.Background(), guard, []string{
		srv.URL + "/search",
		"mailto:someone@acme.test", // must be skipped, not a crawlabie http URL
	}, []string{"debug", "nope"}, 2)
	if err != nil {
		t.Fatalf("mineParamsOnEndpoints failed: %v", err)
	}
	if len(found) != 1 || found[0].Param != "debug" {
		t.Fatalf("expected only 'debug' found, got %+v", found)
	}
}

func TestReconCrawl_MineParamsFieldAppearsInResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/search">search</a></body></html>`))
			return
		}
		if r.URL.Query().Get("debug") != "" {
			_, _ = w.Write([]byte("debug console enabled"))
			return
		}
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
	res, err := s.handleReconCrawl(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_recon_crawl",
		Arguments: map[string]any{
			"target_url":      srv.URL,
			"target_slug":     "cp",
			"mine_params":     true,
			"params":          []any{"debug"},
			"depth":           float64(1),
			"timeout_seconds": float64(8),
			"prefer_katana":   false,
			"format":          "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("handleReconCrawl failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		ParamDiscovery []struct {
			Param string `json:"param"`
		} `json:"param_discovery"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if len(out.ParamDiscovery) == 0 {
		t.Fatalf("expected param_discovery findings with mine_params=true, got:\n%s", txt.Text)
	}
	if !strings.Contains(txt.Text, `"param": "debug"`) {
		t.Errorf("expected 'debug' hidden param in crawl output, got:\n%s", txt.Text)
	}
}

func TestMineParamsOnEndpoints_RespectsMaxEndpoints(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("page"))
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
	cfg, _ := s.loadAndEnforceRequestScope(srv.URL, "cp", "GET", "reconnaissance")
	guard := s.newHTTPGuard(cfg, "cp", "reconnaissance", 10, false)

	var endpoints []string
	for _, p := range []string{"/a", "/b", "/c", "/d", "/e"} {
		endpoints = append(endpoints, srv.URL+p)
	}
	if _, err := s.mineParamsOnEndpoints(context.Background(), guard, endpoints, []string{"q"}, 2); err != nil {
		t.Fatal(err)
	}
	// 2 endpoints x (2 baseline + 1 probe) = 6 requests; the other 3 must be skipped.
	if got := atomic.LoadInt32(&hits); got > 6 {
		t.Errorf("max_endpoints=2 must bound probing, got %d requests", got)
	}
}

package mcp

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

// fakeTakeoverResolver answers CNAME lookups from a table and never touches DNS.
type fakeTakeoverResolver struct {
	cname map[string]string
}

func (r fakeTakeoverResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if v, ok := r.cname[host]; ok {
		return v, nil
	}
	return "", os.ErrNotExist
}

func (r fakeTakeoverResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	return nil, os.ErrNotExist
}

func TestTakeoverScan_FlagsDanglingAndSavesArtifact(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("NoSuchBucket: The specified bucket does not exist"))
	}))
	defer live.Close()
	_, port, _ := net.SplitHostPort(live.Listener.Addr().String())

	root := t.TempDir()
	// The test host is explicitly in scope; everything else must still be rejected.
	scopeYAML := "targets:\n  - \"127.0.0.1\"\n  - \"assets.127.0.0.1.nip.io\"\n"
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	host := "assets.127.0.0.1.nip.io"
	s.takeoverResolver = fakeTakeoverResolver{cname: map[string]string{
		host: host + ".s3.amazonaws.com",
	}}

	res, err := s.handleTakeoverScan(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_takeover_scan",
			Arguments: map[string]any{
				"target_slug": "acme",
				"hosts":       []any{net.JoinHostPort(host, port)},
				"scheme":      "http",
				"format":      "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleTakeoverScan failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Scanned         int `json:"scanned"`
		VulnerableCount int `json:"vulnerable_count"`
		Results         []struct {
			Subdomain  string `json:"subdomain"`
			Vulnerable bool   `json:"vulnerable"`
			Service    string `json:"service"`
		} `json:"results"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if out.Scanned != 1 || out.VulnerableCount != 1 {
		t.Fatalf("expected 1 scanned / 1 vulnerable, got %+v (raw: %s)", out, txt.Text)
	}
	if out.Results[0].Service != "AWS S3" {
		t.Errorf("expected AWS S3, got %+v", out.Results[0])
	}
	if out.SavedPath == "" {
		t.Fatal("expected saved_path")
	}
}

func TestTakeoverScan_BlocksHostOutsideScope(t *testing.T) {
	var hits int
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("NoSuchBucket"))
	}))
	defer live.Close()
	_, port, _ := net.SplitHostPort(live.Listener.Addr().String())

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := s.handleTakeoverScan(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_takeover_scan",
			Arguments: map[string]any{
				"target_slug": "acme",
				"hosts":       []any{net.JoinHostPort("evil.example.com", port)},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope host to be rejected, got %+v", res)
	}
	// It must be rejected by the SCOPE rule, not merely because DNS failed to resolve.
	txt, _ := mcp.AsTextContent(res.Content[0])
	if !strings.Contains(txt.Text, "Scope Guard Violation") {
		t.Errorf("expected a Scope Guard Violation, got: %s", txt.Text)
	}
	if hits != 0 {
		t.Errorf("out-of-scope host must not be requested, got %d hits", hits)
	}
}

func TestTakeoverScan_IgnoresNonStringHostWithoutPanic(t *testing.T) {
	root := t.TempDir()
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleTakeoverScan(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_takeover_scan",
			Arguments: map[string]any{
				"target_slug": "acme",
				"hosts":       []any{123, nil},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected error when no valid string hosts provided, got %+v", res)
	}
}

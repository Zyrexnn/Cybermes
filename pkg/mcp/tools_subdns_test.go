package mcp

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestSubdomainDiscovery_ResolveDNSIncludesRecordsAndNextStep(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"acme.test\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	// Pre-seed discovery output so no network discovery is needed for this assertion.
	if err := os.MkdirAll(filepath.Join(root, "recon", "sub_acme"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "recon", "sub_acme", "subdomains.txt"), []byte("api.acme.test\nwww.acme.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.subdomainResolver = fakeSubdomainDNS{a: map[string][]net.IP{"www.acme.test": {net.ParseIP("203.0.113.9")}}}

	res, err := s.handleResolveSubdomains(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_subdomain_discovery",
			Arguments: map[string]any{
				"domain":      "acme.test",
				"target_slug": "sub_acme",
				"resolve_dns": true,
				"format":      "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleResolveSubdomains failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Resolved []struct {
			Host   string   `json:"host"`
			IPs    []string `json:"ips"`
			Reason string   `json:"reason"`
		} `json:"dns_records"`
		SavedPath string `json:"dns_saved_path"`
		NextTool  string `json:"next_tool"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if len(out.Resolved) != 2 {
		t.Fatalf("expected 2 DNS records, got %+v", out.Resolved)
	}
	if len(out.Resolved[1].IPs) != 1 || out.Resolved[1].IPs[0] != "203.0.113.9" {
		t.Errorf("expected resolved IP for www.acme.test, got %+v", out.Resolved[1])
	}
	if out.Resolved[0].Reason == "" {
		t.Errorf("unresolvable api.acme.test must carry a reason, got %+v", out.Resolved[0])
	}
	if !strings.Contains(out.SavedPath, "dns_records.json") {
		t.Errorf("expected dns_records.json artifact, got %q", out.SavedPath)
	}
	if out.NextTool != "cybermes_takeover_scan" {
		t.Errorf("expected handoff to takeover scan, got %q", out.NextTool)
	}
}

type fakeSubdomainDNS struct {
	a map[string][]net.IP
}

func (f fakeSubdomainDNS) LookupCNAME(ctx context.Context, host string) (string, error) {
	return "", os.ErrNotExist
}

func (f fakeSubdomainDNS) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if v, ok := f.a[host]; ok {
		return v, nil
	}
	return nil, os.ErrNotExist
}

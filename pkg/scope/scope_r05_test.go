package scope

import (
	"context"
	"fmt"
	"net"
	"testing"
)

type stubResolver struct {
	records map[string][]net.IP
	err     error
}

func (s *stubResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if s.err != nil {
		return nil, s.err
	}
	ips, ok := s.records[host]
	if !ok {
		return nil, fmt.Errorf("no records for %s", host)
	}
	return ips, nil
}

func TestResolveAndValidate_BlocksNeverListAndMetadata_F04(t *testing.T) {
	allowFalse := false
	cfg := &ScopeConfig{
		InScope:  []string{"*.example.com"},
		AllowIPs: &allowFalse,
	}

	resolver := &stubResolver{
		records: map[string][]net.IP{
			"loopback.example.com": {net.ParseIP("127.0.0.1")},
			"metadata.example.com": {net.ParseIP("169.254.169.254")},
			"alibaba.example.com":  {net.ParseIP("100.100.100.200")},
			"azure.example.com":    {net.ParseIP("168.63.129.16")},
			"rfc1918.example.com":  {net.ParseIP("10.0.0.5")},
			"nat64.example.com":    {net.ParseIP("64:ff9b::7f00:1")},
			"public.example.com":   {net.ParseIP("93.184.216.34")},
		},
	}

	ctx := context.Background()

	blockedHosts := []string{
		"https://loopback.example.com/admin",
		"https://metadata.example.com/latest/meta-data/",
		"https://alibaba.example.com/",
		"https://azure.example.com/",
		"https://rfc1918.example.com/internal",
		"https://nat64.example.com/loopback",
	}
	for _, target := range blockedHosts {
		res := ResolveAndValidate(ctx, target, cfg, resolver)
		if res.Allowed {
			t.Errorf("F-04 regression: %s must be BLOCKED by never-list, got Allowed=true (%+v)", target, res)
		}
	}

	// Valid public domain must succeed
	pubRes := ResolveAndValidate(ctx, "https://public.example.com/api", cfg, resolver)
	if !pubRes.Allowed || len(pubRes.IPs) != 1 || pubRes.IPs[0].String() != "93.184.216.34" {
		t.Errorf("expected public.example.com to be allowed with pinned IP 93.184.216.34, got %+v", pubRes)
	}

	// dynamic_target_override MUST still reject never-list IPs (loopback/metadata)
	dynCfg := &ScopeConfig{DynamicTargetOverride: true}
	dynRes := ResolveAndValidate(ctx, "https://metadata.example.com/", dynCfg, resolver)
	if dynRes.Allowed {
		t.Errorf("dynamic_target_override must NOT allow metadata IP 169.254.169.254")
	}

	// Explicit IP allowlist (e.g. local httptest 127.0.0.1 in scope.yaml) remains allowed when allow_ips is not false
	localCfg := &ScopeConfig{Targets: []string{"127.0.0.1"}}
	localRes := ResolveAndValidate(ctx, "http://127.0.0.1:8888/health", localCfg, resolver)
	if !localRes.Allowed || len(localRes.IPs) != 1 || localRes.IPs[0].String() != "127.0.0.1" {
		t.Errorf("explicitly allowlisted 127.0.0.1 should remain allowed, got %+v", localRes)
	}
}

func TestValidateRequest_EnforcesRestrictedAndAllowed_F05(t *testing.T) {
	yamlData := `
in_scope:
  - "*.example.com"
restricted:
  destructive_actions: true
  denial_of_service: true
allowed:
  reconnaissance: true
  vulnerability_testing: false
`
	cfg, err := ParseScopeYAML([]byte(yamlData))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}

	// DELETE must be blocked when restricted.destructive_actions is true
	delRes := ValidateRequest("https://api.example.com/users/1", "DELETE", "reconnaissance", cfg)
	if delRes.Allowed {
		t.Errorf("F-05 regression: DELETE must be blocked when restricted.destructive_actions=true, got %+v", delRes)
	}

	// GET with reconnaissance (allowed: true) must succeed
	getRes := ValidateRequest("https://api.example.com/users/1", "GET", "reconnaissance", cfg)
	if !getRes.Allowed {
		t.Errorf("expected GET reconnaissance to be allowed, got %+v", getRes)
	}

	// Active vulnerability_testing must be blocked when allowed.vulnerability_testing=false
	vulnRes := ValidateRequest("https://api.example.com/users/1", "GET", "vulnerability_testing", cfg)
	if vulnRes.Allowed {
		t.Errorf("F-05 regression: vulnerability_testing must be blocked when allowed.vulnerability_testing=false, got %+v", vulnRes)
	}
}

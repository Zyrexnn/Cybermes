package mcp

import (
	"strings"
	"testing"

	"cybermes/pkg/scope"
)

func TestRequestBudget_EnforcesLimitAndUnlimited(t *testing.T) {
	b := NewRequestBudget()

	used, allowed := b.Allow("acme", 2)
	if !allowed || used != 1 {
		t.Fatalf("call 1 expected used=1 allowed=true, got used=%d allowed=%v", used, allowed)
	}
	used, allowed = b.Allow("acme", 2)
	if !allowed || used != 2 {
		t.Fatalf("call 2 expected used=2 allowed=true, got used=%d allowed=%v", used, allowed)
	}
	used, allowed = b.Allow("acme", 2)
	if allowed || used != 2 {
		t.Fatalf("call 3 expected used=2 allowed=false, got used=%d allowed=%v", used, allowed)
	}

	// Separate slug has independent budget
	usedOther, allowedOther := b.Allow("other", 1)
	if !allowedOther || usedOther != 1 {
		t.Fatalf("other slug expected used=1 allowed=true, got used=%d allowed=%v", usedOther, allowedOther)
	}

	// maxRequests <= 0 means unlimited
	for i := 0; i < 5; i++ {
		_, ok := b.Allow("unbounded", 0)
		if !ok {
			t.Fatalf("expected maxRequests=0 to allow unlimited requests")
		}
	}
}

func TestResolveAuthProfile(t *testing.T) {
	cfg := &scope.ScopeConfig{
		TestingAccounts: []scope.TestingAccount{
			{Role: "standard_user", Username: "researcher_a", TokenEnv: "CYBERMES_TEST_TOKEN_A"},
			{Role: "basic_user", Username: "researcher_b", TokenEnv: "CYBERMES_TEST_TOKEN_B"},
			{Role: "missing_env_user", Username: "researcher_c", TokenEnv: "CYBERMES_UNSET_TOKEN_XYZ"},
		},
	}

	t.Setenv("CYBERMES_TEST_TOKEN_A", "dummy-token-alpha")
	t.Setenv("CYBERMES_TEST_TOKEN_B", "Basic dXNlcjpwYXNz")

	// Match by role -> adds Bearer prefix
	hName, hVal, tokenEnv, err := resolveAuthProfile(cfg, "standard_user")
	if err != nil {
		t.Fatalf("unexpected error for standard_user: %v", err)
	}
	if hName != "Authorization" || hVal != "Bearer dummy-token-alpha" || tokenEnv != "CYBERMES_TEST_TOKEN_A" {
		t.Errorf("unexpected resolved auth header: %q=%q env=%q", hName, hVal, tokenEnv)
	}

	// Match by username with explicit scheme -> preserves scheme
	hName2, hVal2, _, err := resolveAuthProfile(cfg, "researcher_b")
	if err != nil {
		t.Fatalf("unexpected error for researcher_b: %v", err)
	}
	if hName2 != "Authorization" || hVal2 != "Basic dXNlcjpwYXNz" {
		t.Errorf("expected Basic scheme preserved, got %q=%q", hName2, hVal2)
	}

	// Missing env var -> error names env var, does not leak secrets
	_, _, _, err = resolveAuthProfile(cfg, "missing_env_user")
	if err == nil || !strings.Contains(err.Error(), "CYBERMES_UNSET_TOKEN_XYZ") {
		t.Errorf("expected error mentioning env var name, got: %v", err)
	}

	// Unknown profile -> clear error
	_, _, _, err = resolveAuthProfile(cfg, "nonexistent_role")
	if err == nil {
		t.Errorf("expected error for unknown auth_profile")
	}
}

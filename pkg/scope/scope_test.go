package scope

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScopeValidation(t *testing.T) {
	yamlContent := `
name: "Acme Bug Bounty Scope"
target_slug: "acme_corp"
in_scope:
  - "*.acme.com"
  - "api.payment.internal"
  - "192.168.1.0/24"
  - "10.0.0.5"
  - "http://staging.partner.org:8080"
out_of_scope:
  - "admin.acme.com"
  - "*.dev.acme.com"
  - "/logout"
  - "/auth/reset-password"
  - "192.168.1.100"
`

	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("Failed to parse scope YAML: %v", err)
	}

	tests := []struct {
		target   string
		expected bool
		name     string
	}{
		{"https://acme.com", true, "Root domain match"},
		{"https://sub.acme.com/api/v1", true, "Subdomain wildcard match"},
		{"http://nested.deep.acme.com", true, "Multi-level subdomain match"},
		{"https://admin.acme.com", false, "Explicit out_of_scope domain"},
		{"https://test.dev.acme.com", false, "Wildcard out_of_scope domain"},
		{"https://acme.com/logout", false, "Excluded path /logout"},
		{"https://acme.com/auth/reset-password", false, "Excluded path /auth/reset-password"},
		{"http://192.168.1.50:8080/app", true, "In-scope CIDR range"},
		{"http://192.168.1.100:8080", false, "Out-of-scope specific IP inside CIDR"},
		{"http://10.0.0.5", true, "Exact IP match"},
		{"http://10.0.0.6", false, "Unlisted IP"},
		{"http://staging.partner.org:8080/dashboard", true, "Host and port match"},
		{"http://staging.partner.org:9090", false, "Port mismatch"},
		{"https://google.com", false, "Unrelated domain"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := ValidateTarget(tt.target, cfg)
			if res.Allowed != tt.expected {
				t.Errorf("Target '%s' expected allowed=%v, got allowed=%v (reason: %s)",
					tt.target, tt.expected, res.Allowed, res.Reason)
			}
		})
	}
}

func TestScopeFindConfig(t *testing.T) {
	tmpDir := t.TempDir()
	reportsDir := filepath.Join(tmpDir, "reports", "test_target")
	if err := os.MkdirAll(reportsDir, 0755); err != nil {
		t.Fatalf("Failed to create temp reports dir: %v", err)
	}

	scopeFile := filepath.Join(reportsDir, "scope.yaml")
	content := `
in_scope:
  - "target.test"
out_of_scope:
  - "secret.target.test"
`
	if err := os.WriteFile(scopeFile, []byte(content), 0644); err != nil {
		t.Fatalf("Failed to write scope file: %v", err)
	}

	cfg, foundPath, err := FindScopeConfig(tmpDir, "test_target")
	if err != nil {
		t.Fatalf("FindScopeConfig failed: %v", err)
	}

	if cfg == nil || len(cfg.InScope) == 0 {
		t.Fatal("Expected non-nil cfg with in_scope rules")
	}

	if foundPath != scopeFile {
		t.Errorf("Expected foundPath=%s, got=%s", scopeFile, foundPath)
	}

	res := ValidateTarget("https://target.test/login", cfg)
	if !res.Allowed {
		t.Errorf("Expected target.test to be allowed")
	}

	resSecret := ValidateTarget("https://secret.target.test", cfg)
	if resSecret.Allowed {
		t.Errorf("Expected secret.target.test to be blocked")
	}
}

func TestScopeTargetsField(t *testing.T) {
	// Root scope.yaml program format: `targets` allowlist instead of `in_scope`.
	yamlContent := `
program: "Cybermes Security Assessment & Bug Bounty"
authorization: "AUTHORIZED"
targets:
  - "*.example.com"
  - "http://127.0.0.1:8888"
out_of_scope:
  - "evil.example.com"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("Failed to parse scope YAML: %v", err)
	}
	if len(cfg.EffectiveInScope()) != 2 {
		t.Fatalf("Expected 2 effective in-scope rules from targets, got %v", cfg.EffectiveInScope())
	}

	tests := []struct {
		target   string
		expected bool
		name     string
	}{
		{"https://app.example.com/api", true, "Targets wildcard match"},
		{"http://127.0.0.1:8888/api/documents/101", true, "Targets URL match"},
		{"https://evil.example.com", false, "Out-of-scope exclusion wins over targets"},
		{"https://unrelated.example.org", false, "Unlisted target blocked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := ValidateTarget(tt.target, cfg)
			if res.Allowed != tt.expected {
				t.Errorf("Target '%s' expected allowed=%v, got allowed=%v (reason: %s)",
					tt.target, tt.expected, res.Allowed, res.Reason)
			}
		})
	}
}

func TestScopeWildcardAllowAll(t *testing.T) {
	// Mirrors the shipped root scope.yaml: targets ["*"] allows operator
	// targets while out_of_scope exclusions still apply.
	yamlContent := `
targets:
  - "*"
out_of_scope:
  - "blocked.example.com"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("Failed to parse scope YAML: %v", err)
	}

	if res := ValidateTarget("https://anything.example.net/path", cfg); !res.Allowed {
		t.Errorf("Expected wildcard '*' to allow arbitrary target (reason: %s)", res.Reason)
	}
	if res := ValidateTarget("https://blocked.example.com", cfg); res.Allowed {
		t.Errorf("Expected out_of_scope to win over wildcard '*'")
	}
	// out_of_scope wildcard blocks everything.
	cfgDenyAll := &ScopeConfig{OutOfScope: []string{"*"}}
	if res := ValidateTarget("https://anything.example.net", cfgDenyAll); res.Allowed {
		t.Errorf("Expected out_of_scope '*' to block all targets")
	}
}

func TestScopeDirectOperatorAuthFallback(t *testing.T) {
	// If cfg is nil, Direct Operator Authorization applies
	res := ValidateTarget("https://custom-target.com:8443/api", nil)
	if !res.Allowed {
		t.Errorf("Expected target to be allowed under Direct Operator Authorization when no scope file is loaded")
	}
	if res.Host != "custom-target.com" || res.Port != "8443" {
		t.Errorf("Expected parsed host and port, got host=%s port=%s", res.Host, res.Port)
	}
	if res.ScopeFound {
		t.Errorf("Expected ScopeFound to be false when cfg is nil")
	}
}

func TestScopeEmptyRulesBlocked(t *testing.T) {
	cfgEmpty := &ScopeConfig{}
	res := ValidateTarget("https://example.org", cfgEmpty)
	if res.Allowed {
		t.Errorf("Expected empty scope configuration without in_scope or out_of_scope rules to be blocked")
	}
}

func TestShippedScopeConfigCanRefuse(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("could not resolve repository root: %v", err)
	}

	cfg, path, err := FindScopeConfig(root, "")
	if err != nil {
		t.Fatalf("FindScopeConfig found no scope file at repository root: %v", err)
	}

	// Shipped scope file must NOT allow arbitrary external targets like example.org
	res := ValidateTarget("https://example.org", cfg)
	if res.Allowed {
		t.Fatalf("the shipped scope file at %s authorises an arbitrary target: "+
			"allowed=%v scope_found=%v reason=%q",
			path, res.Allowed, res.ScopeFound, res.Reason)
	}

	// Shipped scope file MUST allow the local demo/lab targets
	resLocal := ValidateTarget("http://127.0.0.1:8888", cfg)
	if !resLocal.Allowed {
		t.Fatalf("the shipped scope file at %s blocked local test target: %v", path, resLocal.Reason)
	}

	resLocalHost := ValidateTarget("http://localhost:8888/api/login", cfg)
	if !resLocalHost.Allowed {
		t.Fatalf("the shipped scope file at %s blocked localhost test target: %v", path, resLocalHost.Reason)
	}

	// Shipped scope file out_of_scope must block .gov, .mil, .edu
	resGov := ValidateTarget("https://agency.gov", cfg)
	if resGov.Allowed {
		t.Fatalf("the shipped scope file allowed out_of_scope target .gov")
	}
}

func TestScopeDynamicTargetOverride(t *testing.T) {
	yamlContent := `
program: "Test Bounty"
dynamic_target_override: true
targets:
  - "http://127.0.0.1:8888"
out_of_scope:
  - "blocked.example.com"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}
	if !cfg.DynamicTargetOverride {
		t.Errorf("Expected DynamicTargetOverride to be true, got false")
	}
	if !cfg.IsUnrestricted() {
		t.Errorf("Expected IsUnrestricted() to be true when DynamicTargetOverride is true")
	}

	// Unlisted target should be allowed because dynamic_target_override is true
	res := ValidateTarget("https://unlisted-operator-target.com", cfg)
	if !res.Allowed {
		t.Errorf("Expected target to be allowed under dynamic target override, got blocked: %s", res.Reason)
	}
	if res.MatchedBy != "dynamic_target_override: true" {
		t.Errorf("Expected MatchedBy to be 'dynamic_target_override: true', got: %s", res.MatchedBy)
	}

	// Out of scope must STILL be blocked even with dynamic_target_override: true
	resBlocked := ValidateTarget("https://blocked.example.com", cfg)
	if resBlocked.Allowed {
		t.Errorf("Expected out_of_scope target to be blocked even with dynamic_target_override: true")
	}
}

func TestScaffoldTargetScope(t *testing.T) {
	tmpDir := t.TempDir()
	targetSlug := "test_client"
	initialTarget := "https://api.testclient.org"

	filePath, err := ScaffoldTargetScope(tmpDir, targetSlug, initialTarget)
	if err != nil {
		t.Fatalf("ScaffoldTargetScope failed: %v", err)
	}

	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		t.Fatalf("Scaffold file was not created at %s", filePath)
	}

	cfg, err := ParseScopeFile(filePath)
	if err != nil {
		t.Fatalf("Failed to parse generated scaffold: %v", err)
	}

	val := ValidateTarget(initialTarget, cfg)
	if !val.Allowed {
		t.Errorf("Generated scaffold must allow initial target, got: %s", val.Reason)
	}

	// Idempotency: calling again should return existing path without error
	path2, err := ScaffoldTargetScope(tmpDir, targetSlug, initialTarget)
	if err != nil || path2 != filePath {
		t.Errorf("Expected idempotent return of existing scaffold path, got: %v (err: %v)", path2, err)
	}
}

func TestSensitiveDomainBlocking(t *testing.T) {
	config := &ScopeConfig{
		Name:       "Test Scope",
		InScope:    []string{"example.com", "*.example.com"},
		OutOfScope: []string{"*.gov", "*.mil", "*.edu"},
	}

	disallowed := []string{
		"defense.gov",
		"sub.navy.mil",
		"cs.stanford.edu",
		"research.mit.edu",
		"https://defense.gov:443",
		"http://cs.stanford.edu:8080/path",
	}

	for _, target := range disallowed {
		res := ValidateTarget(target, config)
		if res.Allowed {
			t.Errorf("Expected target %q to be blocked as out of scope, but it was allowed", target)
		}

		// Verify fallback operator auth also refuses sensitive domains
		resFallback := ValidateTarget(target, nil)
		if resFallback.Allowed {
			t.Errorf("Expected fallback auth for %q to be rejected as sensitive domain, but it was allowed", target)
		}
	}

	// Verify direct IsSensitiveDomain function handles ports
	if !IsSensitiveDomain("defense.gov:443") {
		t.Errorf("Expected IsSensitiveDomain to return true for defense.gov:443")
	}
	if !IsSensitiveDomain("mit.edu:8443") {
		t.Errorf("Expected IsSensitiveDomain to return true for mit.edu:8443")
	}
	if IsSensitiveDomain("example.com:443") {
		t.Errorf("Expected IsSensitiveDomain to return false for example.com:443")
	}
}

func TestScaffoldIncludesEduOutOfScope(t *testing.T) {
	tmpDir := t.TempDir()
	targetSlug := "test_edu_check"
	initialTarget := "https://api.testclient.org"

	filePath, err := ScaffoldTargetScope(tmpDir, targetSlug, initialTarget)
	if err != nil {
		t.Fatalf("ScaffoldTargetScope failed: %v", err)
	}

	cfg, err := ParseScopeFile(filePath)
	if err != nil {
		t.Fatalf("Failed to parse generated scaffold: %v", err)
	}

	hasEdu := false
	for _, rule := range cfg.OutOfScope {
		if rule == "*.edu" {
			hasEdu = true
			break
		}
	}
	if !hasEdu {
		t.Errorf("Expected generated scaffold out_of_scope to include '*.edu', got: %v", cfg.OutOfScope)
	}
}

func TestSanitizeSlug(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"https://example.com", "example_com"},
		{"http://127.0.0.1:8888/v1/api", "127_0_0_1_8888"},
		{"api.example.com", "api_example_com"},
		{"https://example.com/", "example_com"},
		{"https://example.com?query=1#hash", "example_com"},
		{"  HTTP://EXAMPLE.COM/path  ", "example_com"},
		{"my-target-slug_01", "my-target-slug_01"},
	}

	for _, tt := range tests {
		got := SanitizeSlug(tt.input)
		if got != tt.expected {
			t.Errorf("SanitizeSlug(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestScopeWildcardPathExclusion(t *testing.T) {
	yamlContent := `
in_scope:
  - "*.example.com"
out_of_scope:
  - "*/logout"
  - "*/delete-account"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}

	tests := []struct {
		target   string
		expected bool
		name     string
	}{
		{"https://example.com/logout", false, "Exact */logout blocked"},
		{"https://example.com/logout?all=1", false, "*/logout with query string blocked"},
		{"https://sub.example.com/logout/confirm", false, "Subpath under */logout blocked"},
		{"https://sub.example.com/delete-account", false, "*/delete-account on subdomain blocked"},
		{"https://example.com/logout-help", true, "Non-boundary prefix should not false-match"},
		{"https://example.com/dashboard", true, "Normal path allowed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := ValidateTarget(tt.target, cfg)
			if res.Allowed != tt.expected {
				t.Errorf("Target %q expected allowed=%v, got=%v (reason: %s)", tt.target, tt.expected, res.Allowed, res.Reason)
			}
		})
	}
}

func TestScopeNilIsNotUnrestricted(t *testing.T) {
	var nilCfg *ScopeConfig
	if nilCfg.IsUnrestricted() {
		t.Errorf("Expected (*ScopeConfig)(nil).IsUnrestricted() to be false")
	}
}

func TestScopeRegexFallback(t *testing.T) {
	yamlContent := `
in_scope:
  - "*.example.com"
out_of_scope:
  - "/\\/internal\\/[0-9]+/"
  - "^https://secret\\.example\\.com/.*$"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}

	if res := ValidateTarget("https://app.example.com/internal/42", cfg); res.Allowed {
		t.Errorf("Expected /regex/ rule to block matching URL")
	}
	if res := ValidateTarget("https://secret.example.com/data", cfg); res.Allowed {
		t.Errorf("Expected ^...$ regex rule to block matching URL")
	}
	if res := ValidateTarget("https://app.example.com/public", cfg); !res.Allowed {
		t.Errorf("Expected non-matching URL to be allowed, got: %s", res.Reason)
	}
}

func TestScopeRestrictedAndTestingAccountsParsing(t *testing.T) {
	yamlContent := `
targets:
  - "example.com"
restricted:
  destructive_actions: true
  denial_of_service: true
testing_accounts:
  - role: "standard_user"
    username: "researcher_a"
    token_env: "USER_A_TOKEN"
  - role: "admin_user"
    username: "researcher_b"
    token_env: "USER_B_TOKEN"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}
	if !cfg.Restricted["destructive_actions"] || !cfg.Restricted["denial_of_service"] {
		t.Errorf("Expected restricted flags parsed, got: %+v", cfg.Restricted)
	}
	if len(cfg.TestingAccounts) != 2 {
		t.Fatalf("Expected 2 testing accounts, got %d", len(cfg.TestingAccounts))
	}
	if cfg.TestingAccounts[0].Role != "standard_user" || cfg.TestingAccounts[0].Username != "researcher_a" || cfg.TestingAccounts[0].TokenEnv != "USER_A_TOKEN" {
		t.Errorf("Unexpected first testing account: %+v", cfg.TestingAccounts[0])
	}
}

func TestScopeAllowIPsFalseBlocksRawIP(t *testing.T) {
	yamlContent := `
targets:
  - "*"
allow_ips: false
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}
	if res := ValidateTarget("http://127.0.0.1:8080/api", cfg); res.Allowed {
		t.Errorf("Expected allow_ips: false to block raw IP target, got allowed")
	}
	if res := ValidateTarget("http://10.0.0.1/", cfg); res.Allowed {
		t.Errorf("Expected allow_ips: false to block private raw IP target, got allowed")
	}
	if res := ValidateTarget("https://example.com/api", cfg); !res.Allowed {
		t.Errorf("Expected domain target to still be allowed when allow_ips: false, got: %s", res.Reason)
	}
}

func TestFindScopeConfigReturnsErrorOnMalformedYAML(t *testing.T) {
	tmpDir := t.TempDir()
	targetDir := filepath.Join(tmpDir, "reports", "broken_slug")
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Write invalid YAML
	if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte("targets: [unterminated\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Also write valid root scope.yaml to verify malformed per-target file is NOT silently skipped
	if err := os.WriteFile(filepath.Join(tmpDir, "scope.yaml"), []byte("targets:\n  - \"*\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := FindScopeConfig(tmpDir, "broken_slug")
	if err == nil || cfg != nil {
		t.Fatalf("Expected FindScopeConfig to return error on malformed per-target scope.yaml, got cfg=%v err=%v", cfg, err)
	}
}

func TestScopeWildcardPathNormalizationBypass(t *testing.T) {
	yamlContent := `
in_scope:
  - "*.example.com"
out_of_scope:
  - "*/logout"
  - "*/delete-account"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}

	bypassAttempts := []string{
		"https://example.com//logout",
		"https://example.com/./logout",
		"https://example.com/api/../logout",
		"https://example.com/%6cogout",
		"https://example.com/api/..%2fdelete-account",
	}
	for _, target := range bypassAttempts {
		if res := ValidateTarget(target, cfg); res.Allowed {
			t.Errorf("Expected path normalization bypass %q to be blocked, got allowed (reason: %s)", target, res.Reason)
		}
	}
}

func TestScopeRegexPreservesUppercaseClasses(t *testing.T) {
	yamlContent := `
in_scope:
  - "*.example.com"
out_of_scope:
  - "/\\/id\\/\\D+/"
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}
	// \D+ means non-digits: /id/abc MUST be blocked, /id/123 MUST be allowed
	if res := ValidateTarget("https://app.example.com/id/abc", cfg); res.Allowed {
		t.Errorf("Expected \\D+ regex to block /id/abc")
	}
	if res := ValidateTarget("https://app.example.com/id/123", cfg); !res.Allowed {
		t.Errorf("Expected \\D+ regex to allow numeric /id/123, got blocked: %s", res.Reason)
	}
}

func TestScopeAllowIPsFalseBlocksNonCanonicalIPs(t *testing.T) {
	yamlContent := `
targets:
  - "*"
allow_ips: false
`
	cfg, err := ParseScopeYAML([]byte(yamlContent))
	if err != nil {
		t.Fatalf("ParseScopeYAML failed: %v", err)
	}

	nonCanonical := []string{
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://[fe80::1%25eth0]/",
	}
	for _, target := range nonCanonical {
		if res := ValidateTarget(target, cfg); res.Allowed {
			t.Errorf("Expected non-canonical IP %q to be blocked when allow_ips: false", target)
		}
	}
}

func TestNoiseProfileLimits(t *testing.T) {
	cases := []struct {
		yamlProfile string
		wantDef     int
		wantMax     int
	}{
		{"off", 0, 0},
		{"quiet", 2, 5},
		{"balanced", 10, 25},
		{"", 10, 25},
		{"aggressive", 25, 50},
	}
	for _, tc := range cases {
		raw := "targets:\n  - \"example.com\"\n"
		if tc.yamlProfile != "" {
			raw += "noise_profile: " + tc.yamlProfile + "\n"
		}
		cfg, err := ParseScopeYAML([]byte(raw))
		if err != nil {
			t.Fatalf("ParseScopeYAML(%q): %v", tc.yamlProfile, err)
		}
		gotDef, gotMax := cfg.EffectiveRateLimits()
		if gotDef != tc.wantDef || gotMax != tc.wantMax {
			t.Errorf("profile %q: got (%d, %d), want (%d, %d)", tc.yamlProfile, gotDef, gotMax, tc.wantDef, tc.wantMax)
		}
	}
}




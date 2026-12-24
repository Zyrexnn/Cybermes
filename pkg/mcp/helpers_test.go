package mcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestHelpers_SanitizeAndResolveSlug(t *testing.T) {
	s := &Server{}

	if got := sanitizeSlug("Example.com/API-v1! test"); got != "example_com" {
		t.Errorf("sanitizeSlug failed, got: %s", got)
	}

	if got := s.resolveSlug("", "https://api.target.com"); got != "api_target_com" {
		t.Errorf("resolveSlug with default failed, got: %s", got)
	}

	if got := s.resolveSlug("my_target_slug", "https://api.target.com"); got != "my_target_slug" {
		t.Errorf("resolveSlug with explicit failed, got: %s", got)
	}
}

func TestHelpers_ParseCustomHeaders(t *testing.T) {
	// JSON format
	rawJSON := `{"Authorization": "Bearer test123", "X-Custom-ID": 999}`
	headers := parseCustomHeaders(rawJSON)
	if headers["Authorization"] != "Bearer test123" || headers["X-Custom-ID"] != "999" {
		t.Errorf("parseCustomHeaders JSON failed, got: %v", headers)
	}

	// Line by line format
	rawLines := "Authorization: Bearer line_token\nX-Tenant: test-corp\n# comment line\n\n"
	headers2 := parseCustomHeaders(rawLines)
	if headers2["Authorization"] != "Bearer line_token" || headers2["X-Tenant"] != "test-corp" {
		t.Errorf("parseCustomHeaders lines failed, got: %v", headers2)
	}

	// Empty
	if got := parseCustomHeaders(""); got != nil {
		t.Errorf("expected nil for empty headers, got: %v", got)
	}
}

func TestHelpers_SeverityBadges(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"critical", "🔴 **CRITICAL**"},
		{"CRITICAL", "🔴 **CRITICAL**"},
		{"high", "🟠 **HIGH**"},
		{"medium", "🟡 **MEDIUM**"},
		{"low", "🔵 **LOW**"},
		{"info", "🔵 **LOW**"},
	}

	for _, tc := range tests {
		if got := getSeverityBadge(tc.input); got != tc.expected {
			t.Errorf("getSeverityBadge(%s) = %s, expected %s", tc.input, got, tc.expected)
		}
	}
}

func TestHelpers_IsSafeSubpath(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "cybermes-path-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	subDir := filepath.Join(tmpDir, "subfolder")
	_ = os.MkdirAll(subDir, 0755)
	safeFile := filepath.Join(subDir, "file.txt")

	if !isSafeSubpath(tmpDir, safeFile) {
		t.Errorf("expected %s to be safe inside %s", safeFile, tmpDir)
	}

	// Traversal attempt
	traversalPath := filepath.Join(tmpDir, "..", "outside.txt")
	if isSafeSubpath(tmpDir, traversalPath) {
		t.Errorf("expected traversal path %s to be rejected", traversalPath)
	}

	// Same dir
	if isSafeSubpath(tmpDir, tmpDir) {
		t.Errorf("base dir itself should not be considered a subpath")
	}
}

func TestResource_PathTraversalProtection(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "cybermes-res-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	skillsDir := filepath.Join(tmpDir, "skills")
	reportsDir := filepath.Join(tmpDir, "reports")
	_ = os.MkdirAll(skillsDir, 0755)
	_ = os.MkdirAll(reportsDir, 0755)

	cfg := Config{
		RootDir:    tmpDir,
		SkillsDir:  skillsDir,
		ReportsDir: reportsDir,
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	// Attempt path traversal via skills://
	_, err = s.handleReadSkillResource(context.Background(), mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{
			URI: "skills://../../etc/passwd",
		},
	})
	if err == nil {
		t.Errorf("expected error for path traversal in skills resource, got nil")
	}

	// Attempt path traversal via reports://
	_, err = s.handleReadReportResource(context.Background(), mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{
			URI: "reports://../../etc/passwd/summary",
		},
	})
	if err == nil {
		t.Errorf("expected error for path traversal in reports resource, got nil")
	}
}

func TestEnforceScope_FailClosedOnMalformedYAML(t *testing.T) {
	tmpDir := t.TempDir()
	slug := "bad_yaml_target"
	targetDir := filepath.Join(tmpDir, "reports", slug)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte("targets: [broken\n"), 0644); err != nil {
		t.Fatal(err)
	}

	s := &Server{cfg: Config{RootDir: tmpDir}}
	res := s.enforceScope("https://example.com", slug)
	if res == nil || !res.IsError {
		t.Fatalf("expected enforceScope to fail-closed on malformed scope.yaml, got: %v", res)
	}
}

func TestEnforceScope_FailClosedWhenNoScopeConfig(t *testing.T) {
	tmpDir := t.TempDir()
	s := &Server{cfg: Config{RootDir: tmpDir}}
	res := s.enforceScope("https://example.com", "no_scope_slug")
	if res == nil || !res.IsError {
		t.Fatalf("expected enforceScope to fail-closed when no scope.yaml exists, got: %v", res)
	}
}

func TestIsSafeSubpath_RejectsSymlinkEscape(t *testing.T) {
	baseDir := t.TempDir()
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "outside.txt")
	if err := os.WriteFile(secretFile, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}

	subDir := filepath.Join(baseDir, "recon", "acme")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(subDir, "leak.txt")
	if err := os.Symlink(secretFile, symFile); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	if isSafeSubpath(baseDir, symFile) {
		t.Errorf("expected symlink escaping baseDir to be rejected")
	}

	// Also test symlinked directory with a non-existent child file (write target)
	symDir := filepath.Join(subDir, "escape_dir")
	if err := os.Symlink(outsideDir, symDir); err != nil {
		t.Skipf("symlink dir not supported: %v", err)
	}
	if isSafeSubpath(baseDir, filepath.Join(symDir, "newfile.txt")) {
		t.Errorf("expected write target through symlinked dir escaping baseDir to be rejected")
	}

	// Dangling symlink pointing to non-existent file outside baseDir MUST be rejected
	danglingFile := filepath.Join(subDir, "dangling_secrets.json")
	if err := os.Symlink(filepath.Join(outsideDir, "future_leaked.json"), danglingFile); err != nil {
		t.Skipf("dangling symlink not supported: %v", err)
	}
	if isSafeSubpath(baseDir, danglingFile) {
		t.Errorf("expected dangling symlink file escaping baseDir to be rejected")
	}

	// Dangling symlink directory with child path MUST be rejected
	danglingDir := filepath.Join(subDir, "dangling_dir")
	if err := os.Symlink(filepath.Join(outsideDir, "future_dir"), danglingDir); err != nil {
		t.Skipf("dangling dir symlink not supported: %v", err)
	}
	if isSafeSubpath(baseDir, filepath.Join(danglingDir, "payload.txt")) {
		t.Errorf("expected write target inside dangling symlink dir to be rejected")
	}
}

func TestIsSafeSubpath_AllowsNewFileInsideBase(t *testing.T) {
	baseDir := t.TempDir()
	newPath := filepath.Join(baseDir, "recon", "acme", "out.txt")
	if !isSafeSubpath(baseDir, newPath) {
		t.Errorf("expected non-existent child path inside baseDir to be allowed")
	}
	escapePath := filepath.Join(baseDir, "recon", "acme", "..", "..", "..", "escape.txt")
	if isSafeSubpath(baseDir, escapePath) {
		t.Errorf("expected traversal path outside baseDir to be rejected")
	}
}

func TestNormalizeRateLimit(t *testing.T) {
	if got := normalizeRateLimit(0, 10, 25); got != 10 {
		t.Errorf("expected default 10 for 0, got %d", got)
	}
	if got := normalizeRateLimit(-5, 10, 25); got != 10 {
		t.Errorf("expected default 10 for negative, got %d", got)
	}
	if got := normalizeRateLimit(15, 10, 25); got != 15 {
		t.Errorf("expected 15, got %d", got)
	}
	if got := normalizeRateLimit(200, 10, 25); got != 25 {
		t.Errorf("expected clamp to max 25, got %d", got)
	}
}


package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cybermes/pkg/provenance"
	"cybermes/pkg/secrets"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerSecretsTools() {
	tool := mcp.NewTool(
		"cybermes_scan_secrets",
		mcp.WithDescription("Scan raw text, code snippets, HTTP responses, or local files/directories for credentials and API keys using Cybermes' 48-pattern high-precision secret detector (AWS, GCP, GitHub, Slack, Stripe, Private Keys, JWTs, etc.)."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"content",
			mcp.Description("Raw text, source code, HTTP payload, or config file content to scan for leaks directly in memory."),
		),
		mcp.WithString(
			"path",
			mcp.Description("Path to a local file or directory to scan recursively. Can be relative to workspace or absolute."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Optional target slug to save unmasked raw findings locally to recon/<target_slug>/secrets.json (0600) while keeping MCP output masked by default."),
		),
		mcp.WithString(
			"min_severity",
			mcp.Description("Minimum severity threshold to report: 'low', 'medium', 'high', 'critical'."),
			mcp.Enum("low", "medium", "high", "critical"),
			mcp.DefaultString("low"),
		),
		mcp.WithBoolean(
			"mask_secrets",
			mcp.Description("Mask the sensitive inner characters of detected secrets (e.g. 'AKIA...X9Z') to prevent context leak (default: true)."),
			mcp.DefaultBool(true),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default summary list) or 'json' (structured findings)."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	s.mcpServer.AddTool(tool, s.handleScanSecrets)
}

func (s *Server) handleScanSecrets(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	content := request.GetString("content", "")
	targetPath := request.GetString("path", "")
	rawSlug := strings.TrimSpace(request.GetString("target_slug", ""))
	minSev := strings.ToLower(request.GetString("min_severity", "low"))
	mask := request.GetBool("mask_secrets", true)
	format := request.GetString("format", "markdown")

	if content == "" && targetPath == "" {
		return mcp.NewToolResultError("Either 'content' (raw text) or 'path' (file/directory) must be provided."), nil
	}

	var findings []secrets.Finding

	if content != "" {
		findings = secrets.ScanText(content, "raw_content")
	} else {
		// Confine path strictly inside RootDir via os.OpenRoot (blocks absolute paths outside root, "..", and symlink escapes).
		if filepath.IsAbs(strings.TrimSpace(targetPath)) {
			absRoot, _ := filepath.Abs(s.cfg.RootDir)
			rel, rErr := filepath.Rel(absRoot, strings.TrimSpace(targetPath))
			if rErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return mcp.NewToolResultError(fmt.Sprintf("Access Denied: path %q is outside workspace root", targetPath)), nil
			}
		}
		relPath, absPath, err := resolveConfinedRelPath(s.cfg.RootDir, targetPath)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: %v", err)), nil
		}
		if isProtectedWorkspaceSecretPath(relPath) {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: protected workspace secret path %q cannot be read via cybermes_scan_secrets", relPath)), nil
		}

		info, err := os.Stat(absPath)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Target path not found: %s", targetPath)), nil
		}

		if info.IsDir() {
			findings, err = secrets.ScanDirectory(absPath, 8)
		} else {
			findings, err = secrets.ScanFile(absPath)
		}
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Scanning error: %v", err)), nil
		}
	}

	filtered := filterFindingsBySeverity(findings, minSev)

	if len(filtered) == 0 {
		return mcp.NewToolResultText("✅ No secrets or credential leaks detected matching criteria."), nil
	}

	// Save unmasked raw findings locally (0600) when target_slug is provided
	savedPath := ""
	if rawSlug != "" {
		slug := sanitizeSlug(rawSlug)
		if slug != "" {
			rawRel := filepath.ToSlash(filepath.Join("recon", slug, "secrets.json"))
			rawAbs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(rawRel))
			if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), rawAbs) {
				if err := os.MkdirAll(filepath.Dir(rawAbs), 0755); err == nil {
					rawPayload := map[string]any{
						"total_detected": len(findings),
						"reported_count": len(filtered),
						"min_severity":   minSev,
						"findings":       filtered,
					}
					if rawJSON, err := json.MarshalIndent(rawPayload, "", "  "); err == nil {
						if err := os.WriteFile(rawAbs, rawJSON, 0600); err == nil {
							_ = os.Chmod(rawAbs, 0600)
							savedPath = rawRel
							_ = provenance.WriteManifest(s.cfg.RootDir, rawRel, provenance.Manifest{
								Tool:       "cybermes_scan_secrets",
								TargetSlug: slug,
							})
						}
					}
				}
			}
		}
	}

	// Mask findings for MCP response when mask_secrets is true (default)
	responseFindings := make([]secrets.Finding, len(filtered))
	copy(responseFindings, filtered)
	if mask {
		for i := range responseFindings {
			responseFindings[i].Match = maskSecret(responseFindings[i].Match)
		}
	}

	if format == "json" {
		out := map[string]any{
			"total_detected": len(findings),
			"reported_count": len(responseFindings),
			"min_severity":   minSev,
			"findings":       responseFindings,
		}
		if savedPath != "" {
			out["saved_path"] = savedPath
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### 🚨 Cybermes Secret Scan: Found %d Leaked Credential(s)\n\n", len(responseFindings)))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Local Raw Artifact (0600)**: `%s`\n\n", savedPath))
	}
	sb.WriteString("| Severity | Pattern Type | Category | Location | Masked Match |\n")
	sb.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")

	for _, f := range responseFindings {
		sevBadge := getSeverityBadge(f.Severity)
		loc := f.Source
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.Source, f.Line)
		}
		sb.WriteString(fmt.Sprintf("| %s | `%s` | `%s` | `%s` | `%s` |\n",
			sevBadge, f.Pattern, f.Category, loc, f.Match))
	}

	sb.WriteString("\n⚠️ *Action Item: Revoke and rotate exposed credentials immediately.*")
	return mcp.NewToolResultText(sb.String()), nil
}

func filterFindingsBySeverity(findings []secrets.Finding, minSev string) []secrets.Finding {
	rank := map[string]int{
		"critical": 4,
		"high":     3,
		"medium":   2,
		"low":      1,
	}

	minRank := rank[minSev]
	if minRank == 0 {
		minRank = 1
	}

	var out []secrets.Finding
	for _, f := range findings {
		r := rank[strings.ToLower(f.Severity)]
		if r >= minRank {
			out = append(out, f)
		}
	}
	return out
}

func isProtectedWorkspaceSecretPath(relPath string) bool {
	norm := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(filepath.Clean(relPath)), "./"))
	base := filepath.Base(norm)
	if strings.HasPrefix(norm, ".cybermes/") || norm == ".cybermes" ||
		strings.HasPrefix(norm, ".hermes/") || norm == ".hermes" {
		return true
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	if strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") {
		return true
	}
	if !strings.HasPrefix(norm, "recon/") {
		if (strings.Contains(base, "credentials") || strings.Contains(base, "secrets")) && strings.HasSuffix(base, ".json") {
			return true
		}
	}
	return false
}

func maskSecret(raw string) string {
	raw = strings.TrimSpace(raw)
	n := len(raw)
	if n <= 6 {
		return "******"
	}
	if n <= 12 {
		return raw[:2] + strings.Repeat("*", n-4) + raw[n-2:]
	}
	return raw[:4] + "..." + raw[n-4:]
}

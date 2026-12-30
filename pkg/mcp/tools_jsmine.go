package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cybermes/pkg/jsmine"
	"cybermes/pkg/scope"
	"cybermes/pkg/secrets"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerJsMineTools() {
	tool := mcp.NewTool(
		"cybermes_js_mine",
		mcp.WithDescription("Mine a JavaScript bundle (in-scope URL or workspace file) for hidden API endpoints, leaked secrets, and sourceMappingURL references. When a referenced .map is in scope it is fetched and unpacked, exposing original source paths and any secrets inside sourcesContent. Saves results to recon/<slug>/js_mine.json."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithString("url", mcp.Description("In-scope http(s) URL of the bundle to mine.")),
		mcp.WithString("path", mcp.Description("Workspace-relative path to a local bundle instead of url.")),
		mcp.WithBoolean("follow_source_maps", mcp.Description("Fetch and unpack in-scope .map files referenced by the bundle (default: true)."), mcp.DefaultBool(true)),
		mcp.WithNumber("timeout_seconds", mcp.Description("Request timeout in seconds (default: 20)."), mcp.DefaultNumber(20)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleJsMine)
}

type jsMineReport struct {
	Source           string              `json:"source"`
	Endpoints        []jsmine.Endpoint   `json:"endpoints"`
	Secrets          []map[string]any    `json:"secrets"`
	SourceMaps       []string            `json:"source_maps"`
	SourceMapsParsed []*jsmine.SourceMap `json:"source_maps_parsed"`
}

func (s *Server) handleJsMine(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	rawURL := strings.TrimSpace(request.GetString("url", ""))
	localPath := strings.TrimSpace(request.GetString("path", ""))
	if rawURL == "" && localPath == "" {
		return mcp.NewToolResultError("either 'url' or 'path' must be provided"), nil
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))
	followMaps := request.GetBool("follow_source_maps", true)
	timeout := time.Duration(normalizeRateLimit(request.GetInt("timeout_seconds", 20), 20, 60)) * time.Second

	var cfg *scope.ScopeConfig
	if rawURL != "" {
		loaded, scopeErr := s.loadAndEnforceRequestScope(rawURL, targetSlug, "GET", "reconnaissance")
		if scopeErr != nil {
			return scopeErr, nil
		}
		cfg = loaded
	}

	data, err := s.fetchJsBundle(ctx, cfg, targetSlug, rawURL, localPath, timeout)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	res, err := jsmine.Mine(data, rawURL)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("js mine failed: %v", err)), nil
	}

	report := &jsMineReport{
		Source:     res.Source,
		Endpoints:  res.Endpoints,
		SourceMaps: res.SourceMaps,
	}
	for _, f := range res.Secrets {
		report.Secrets = append(report.Secrets, map[string]any{
			"pattern": f.Pattern, "severity": f.Severity, "category": f.Category,
			"match": f.Match, "line": f.Line,
		})
	}

	if followMaps && rawURL != "" {
		for _, ref := range res.SourceMaps {
			smData, fErr := s.fetchJsBundle(ctx, cfg, targetSlug, ref, "", timeout)
			if fErr != nil {
				continue
			}
			if sm, pErr := jsmine.ParseSourceMap(smData); pErr == nil {
				sm.SourceURL = ref
				report.SourceMapsParsed = append(report.SourceMapsParsed, sm)
			}
		}
	}

	savedPath := s.saveReconJSON(targetSlug, "js_mine.json", "cybermes_js_mine", rawURL, 0, report)
	return s.renderJsMine(format, report, savedPath)
}

// fetchJsBundle fetches a bundle from a scope-guarded URL or reads it from the workspace.
func (s *Server) fetchJsBundle(ctx context.Context, cfg *scope.ScopeConfig, targetSlug, rawURL, localPath string, timeout time.Duration) ([]byte, error) {
	if localPath != "" {
		rel, _, err := resolveConfinedRelPath(s.cfg.RootDir, localPath)
		if err != nil {
			return nil, fmt.Errorf("Access Denied: %v", err)
		}
		if isProtectedWorkspaceSecretPath(rel) {
			return nil, fmt.Errorf("Access Denied: protected path %q", rel)
		}
		fullPath := filepath.Join(s.cfg.RootDir, filepath.FromSlash(rel))
		info, err := os.Stat(fullPath)
		if err != nil {
			return nil, err
		}
		if info.Size() > 16*1024*1024 {
			return nil, fmt.Errorf("file exceeds 16 MB safety limit")
		}
		return os.ReadFile(fullPath)
	}

	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return nil, fmt.Errorf("Scope Guard Violation: noise_profile is set to 'off'; active HTTP requests are disabled")
	}
	guard := s.newHTTPGuard(cfg, targetSlug, "reconnaissance", defRate, false)
	if err := guard.ValidateURL(ctx, rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Cybermes-JSMine/3.5 (Authorized Security Assessment)")
	resp, err := guard.Client(timeout).Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("failed to fetch %s: HTTP %d", rawURL, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
}

func (s *Server) renderJsMine(format string, report *jsMineReport, savedPath string) (*mcp.CallToolResult, error) {
	// Mask secret values in MCP context output while keeping raw findings in the
	// local 0600 artifact (recon/<slug>/js_mine.json).
	maskedSecrets := make([]map[string]any, 0, len(report.Secrets))
	for _, sec := range report.Secrets {
		cp := make(map[string]any, len(sec))
		for k, v := range sec {
			if k == "match" {
				if raw, ok := v.(string); ok {
					cp[k] = maskSecret(raw)
					continue
				}
			}
			cp[k] = v
		}
		maskedSecrets = append(maskedSecrets, cp)
	}
	var maskedMaps []*jsmine.SourceMap
	for _, sm := range report.SourceMapsParsed {
		if sm == nil {
			continue
		}
		smCopy := *sm
		// Omit raw sourcesContent from MCP context to avoid leaking unmasked
		// secrets; the full unpacked map stays in the local 0600 artifact.
		smCopy.SourcesContent = nil
		if len(sm.Secrets) > 0 {
			smCopy.Secrets = append([]secrets.Finding(nil), sm.Secrets...)
			for i := range smCopy.Secrets {
				smCopy.Secrets[i].Match = maskSecret(smCopy.Secrets[i].Match)
			}
		}
		maskedMaps = append(maskedMaps, &smCopy)
	}
	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"source":                   report.Source,
		"endpoints":                report.Endpoints,
		"secrets":                  maskedSecrets,
		"source_maps":              report.SourceMaps,
		"source_maps_parsed":       maskedMaps,
		"saved_path":               savedPath,
	}
	if format == "json" {
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🧩 JS Bundle Mining: `%s`\n\n", report.Source))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Endpoints**: `%d`\n", len(report.Endpoints)))
	sb.WriteString(fmt.Sprintf("- **Secrets**: `%d`\n", len(report.Secrets)))
	sb.WriteString(fmt.Sprintf("- **Source Maps**: `%d` (parsed: %d)\n", len(report.SourceMaps), len(report.SourceMapsParsed)))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n", savedPath))
	}
	sb.WriteString("\n### Endpoints\n\n")
	for _, e := range report.Endpoints {
		sb.WriteString(fmt.Sprintf("- `%s`\n", e.Path))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cybermes/pkg/fuzz"
	"cybermes/pkg/provenance"
	"github.com/mark3labs/mcp-go/mcp"
)

const defaultParamWordlist = "burp-parameter-names.txt"

func (s *Server) registerParamTools() {
	tool := mcp.NewTool(
		"cybermes_param_discover",
		mcp.WithDescription("Discover hidden query parameters on an in-scope URL by comparing each candidate against a double-checked baseline (status code, body hash, length). Accepts an explicit param list or a built-in wordlist name (e.g. 'burp-parameter-names.txt'). Saves results to recon/<slug>/parammine.json."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_url", mcp.Required(), mcp.Description("In-scope URL to probe (existing query string is preserved).")),
		mcp.WithString("target_slug", mcp.Description("Target slug for scope resolution, request budget, and artifact storage.")),
		mcp.WithArray("params", mcp.WithStringItems(), mcp.Description("Explicit candidate parameter names. Falls back to the wordlist when empty.")),
		mcp.WithString("wordlist", mcp.Description("Built-in wordlist filename in tools/wordlists/ (default: 'burp-parameter-names.txt').")),
		mcp.WithNumber("max_params", mcp.Description("Maximum candidate parameters to probe (default: 300, max: 2000)."), mcp.DefaultNumber(300)),
		mcp.WithNumber("rate_limit", mcp.Description("Maximum requests per second (default: 10, max: 25)."), mcp.DefaultNumber(10)),
		mcp.WithNumber("timeout_seconds", mcp.Description("Execution timeout in seconds (default: 60)."), mcp.DefaultNumber(60)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleParamDiscover)
}

// paramCandidates resolves the explicit params list, falling back to a built-in wordlist.
func (s *Server) paramCandidates(request mcp.CallToolRequest) ([]string, error) {
	var words []string
	if raw, ok := request.GetArguments()["params"].([]any); ok {
		for _, p := range raw {
			if w := strings.TrimSpace(fmt.Sprintf("%v", p)); w != "" {
				words = append(words, w)
			}
		}
	}
	if len(words) > 0 {
		return words, nil
	}
	wlName := strings.TrimSpace(request.GetString("wordlist", defaultParamWordlist))
	resolved, err := s.resolveSafeWordlistPath(wlName)
	if err != nil {
		return nil, err
	}
	_, words, wErr := fuzz.ResolveWordlist(resolved, s.cfg.ToolsDir, s.cfg.RootDir)
	return words, wErr
}

func (s *Server) handleParamDiscover(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rawURL := strings.TrimSpace(request.GetString("target_url", ""))
	if rawURL == "" {
		return mcp.NewToolResultError("target_url parameter is required"), nil
	}
	base, err := url.Parse(rawURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return mcp.NewToolResultError(fmt.Sprintf("invalid http/https url %q", rawURL)), nil
	}
	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), rawURL)
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	maxParams := request.GetInt("max_params", 300)
	if maxParams <= 0 {
		maxParams = 300
	}
	if maxParams > 2000 {
		maxParams = 2000
	}
	rateLimit := normalizeRateLimit(request.GetInt("rate_limit", 10), 10, 25)
	timeoutSec := request.GetInt("timeout_seconds", 60)
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	timeout := time.Duration(timeoutSec) * time.Second

	words, wErr := s.paramCandidates(request)
	if wErr != nil {
		return mcp.NewToolResultError(fmt.Sprintf("wordlist error: %v", wErr)), nil
	}
	if len(words) > maxParams {
		words = words[:maxParams]
	}
	if len(words) == 0 {
		return mcp.NewToolResultError("no parameter candidates to probe"), nil
	}

	cfg, scopeErr := s.loadAndEnforceRequestScope(rawURL, targetSlug, "GET", "vulnerability_testing")
	if scopeErr != nil {
		return scopeErr, nil
	}
	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active HTTP requests are disabled"), nil
	}
	guard := s.newHTTPGuard(cfg, targetSlug, "vulnerability_testing", defRate, false)
	if err := guard.ValidateURL(ctx, rawURL); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if rateLimit > maxRate {
		rateLimit = maxRate
	}

	result, err := fuzz.DiscoverParams(ctx, fuzz.DiscoverParamsOptions{
		BaseURL:    base,
		ParamWords: words,
		RateLimit:  rateLimit,
		Timeout:    timeout,
		Probe:      fuzz.NewProbeFunc(ctx, fuzz.FuzzOptions{HTTPClient: guard.Client(timeout)}),
		URLValidator: func(vCtx context.Context, nextURL string) error {
			return guard.ValidateURL(vCtx, nextURL)
		},
	})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("parameter discovery failed: %v", err)), nil
	}

	savedPath := s.saveParamArtifact(targetSlug, rawURL, result)
	return s.renderParamResult(format, result, savedPath)
}

// saveParamArtifact writes recon/<slug>/parammine.json with a provenance manifest
// and returns the workspace-relative path, or "" when it could not be saved.
func (s *Server) saveParamArtifact(targetSlug, rawURL string, result *fuzz.DiscoverParamsResult) string {
	if targetSlug == "" {
		return ""
	}
	rel := filepath.ToSlash(filepath.Join("recon", targetSlug, "parammine.json"))
	abs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(rel))
	if !isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), abs) {
		return ""
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
		return ""
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return ""
	}
	if err := os.WriteFile(abs, encoded, 0600); err != nil {
		return ""
	}
	_ = os.Chmod(abs, 0600)
	if err := provenance.WriteManifest(s.cfg.RootDir, rel, provenance.Manifest{
		Tool:       "cybermes_param_discover",
		TargetSlug: targetSlug,
		TargetURL:  rawURL,
		ElapsedMs:  result.DurationMs,
	}); err != nil {
		return ""
	}
	return rel
}

func (s *Server) renderParamResult(format string, result *fuzz.DiscoverParamsResult, savedPath string) (*mcp.CallToolResult, error) {
	if format == "json" {
		data, err := json.MarshalIndent(map[string]any{
			"untrusted_target_content": true,
			"content_security_note":    untrustedTargetContentNote,
			"target_url":               result.TargetURL,
			"total_probed":             result.TotalProbed,
			"found":                    result.Found,
			"saved_path":               savedPath,
			"duration_ms":              result.DurationMs,
		}, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("failed to marshal JSON: %v", err)), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🔎 Parameter Discovery: `%s`\n\n", result.TargetURL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Total Probed**: `%d`\n", result.TotalProbed))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n", savedPath))
	}
	if len(result.Found) == 0 {
		sb.WriteString("\nℹ️ No hidden parameters found.\n")
		return mcp.NewToolResultText(sb.String()), nil
	}
	sb.WriteString("\n| Param | Status | Length | Probe URL |\n| :--- | :---: | ---: | :--- |\n")
	for _, f := range result.Found {
		sb.WriteString(fmt.Sprintf("| `%s` | `%d` | `%d` | `%s` |\n", f.Param, f.StatusCode, f.ContentLength, f.URL))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

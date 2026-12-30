package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"cybermes/pkg/cors"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerCorsTools() {
	tool := mcp.NewTool(
		"cybermes_cors_test",
		mcp.WithDescription("Actively test CORS policy by sending nonce-tagged attacker origins (two attacker hosts, null, prefix-match, suffix-match) and judging Access-Control-Allow-Origin / Allow-Credentials. A reflected attacker origin WITH credentials is a strong confirmation (the nonce makes coincidence impossible). Evidence is saved to recon/<slug>/cors.json."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithString("url", mcp.Required(), mcp.Description("In-scope URL to test CORS against.")),
		mcp.WithString("host", mcp.Description("Host used to build the prefix/suffix probes (defaults to the URL host).")),
		mcp.WithString("method", mcp.Description("HTTP method for the probes."), mcp.Enum("GET", "POST", "OPTIONS"), mcp.DefaultString("GET")),
		mcp.WithNumber("timeout_seconds", mcp.Description("Execution timeout in seconds (default: 30)."), mcp.DefaultNumber(30)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleCorsTest)
}

type corsReport struct {
	URL       string         `json:"url"`
	Tested    int            `json:"tested"`
	Confirmed bool           `json:"confirmed"`
	Findings  []cors.Finding `json:"findings"`
}

func (s *Server) handleCorsTest(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	rawURL := strings.TrimSpace(request.GetString("url", ""))
	if rawURL == "" {
		return mcp.NewToolResultError("url parameter is required"), nil
	}
	method := strings.ToUpper(strings.TrimSpace(request.GetString("method", "GET")))
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodOptions:
	default:
		method = http.MethodGet
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))
	timeout := time.Duration(normalizeRateLimit(request.GetInt("timeout_seconds", 30), 30, 60)) * time.Second

	host := strings.TrimSpace(request.GetString("host", ""))
	if host == "" {
		if u, err := url.Parse(rawURL); err == nil {
			host = u.Hostname()
		}
	}

	cfg, scopeErr := s.loadAndEnforceRequestScope(rawURL, targetSlug, method, "vulnerability_testing")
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
	client := guard.Client(timeout)

	probes := cors.ProbesFor(host, nonceHex())
	responses := make([]cors.Response, 0, len(probes))
	var baselineStatus int
	for i, p := range probes {
		if ctx.Err() != nil {
			break
		}
		req, rErr := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if rErr != nil {
			responses = append(responses, cors.Response{})
			continue
		}
		req.Header.Set("Origin", p.Origin)
		req.Header.Set("User-Agent", "Cybermes-CORSTest/3.5 (Authorized Security Assessment)")
		resp, dErr := client.Do(req)
		if dErr != nil {
			responses = append(responses, cors.Response{})
			continue
		}
		if i == 0 {
			baselineStatus = resp.StatusCode
		}
		responses = append(responses, cors.Response{StatusCode: resp.StatusCode, Header: resp.Header})
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}

	verdict := cors.Evaluate(probes, responses, baselineStatus)
	report := &corsReport{URL: rawURL, Tested: verdict.Tested, Confirmed: verdict.Confirmed, Findings: verdict.Findings}
	savedPath := s.saveReconJSON(targetSlug, "cors.json", "cybermes_cors_test", rawURL, 0, report)
	return s.renderCors(format, report, savedPath)
}

func (s *Server) renderCors(format string, report *corsReport, savedPath string) (*mcp.CallToolResult, error) {
	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"url":                      report.URL,
		"tested":                   report.Tested,
		"confirmed":                report.Confirmed,
		"findings":                 report.Findings,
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
	sb.WriteString(fmt.Sprintf("# 🌐 CORS Test: `%s`\n\n", report.URL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Probes**: `%d` | **Confirmed**: `%v`\n", report.Tested, report.Confirmed))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n", savedPath))
	}
	for _, f := range report.Findings {
		sb.WriteString(fmt.Sprintf("\n- `%s` [%s/%s] %s\n", f.Label, f.Risk, f.Strength, f.Note))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

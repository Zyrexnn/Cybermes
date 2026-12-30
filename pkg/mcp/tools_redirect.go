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

	"cybermes/pkg/redirect"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerRedirectTools() {
	tool := mcp.NewTool(
		"cybermes_open_redirect",
		mcp.WithDescription("Test named query parameters for open redirects by injecting nonce-tagged canary URLs (absolute, protocol-relative, backslash) and inspecting the raw Location header. Only a 3xx redirect whose Location host is the canary confirms; the canary appearing as a query value on the same host is not a finding. Evidence is saved to recon/<slug>/redirect.json."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithString("url", mcp.Required(), mcp.Description("In-scope URL carrying the redirect parameter (its own query string is preserved).")),
		mcp.WithArray("params", mcp.WithStringItems(), mcp.Description("Parameter names to test. Defaults to a built-in list of common redirect parameter names.")),
		mcp.WithNumber("max_params", mcp.Description("Maximum parameters to test (default: 20, max: 40)."), mcp.DefaultNumber(20)),
		mcp.WithNumber("timeout_seconds", mcp.Description("Execution timeout in seconds (default: 60)."), mcp.DefaultNumber(60)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleOpenRedirect)
}

type redirectReport struct {
	URL       string             `json:"url"`
	Tested    int                `json:"tested"`
	Confirmed bool               `json:"confirmed"`
	Findings  []redirect.Finding `json:"findings"`
}

func (s *Server) handleOpenRedirect(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	rawURL := strings.TrimSpace(request.GetString("url", ""))
	if rawURL == "" {
		return mcp.NewToolResultError("url parameter is required"), nil
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))
	maxParams := normalizeRateLimit(request.GetInt("max_params", 20), 20, 40)
	timeout := time.Duration(normalizeRateLimit(request.GetInt("timeout_seconds", 60), 60, 120)) * time.Second

	params := redirect.DefaultParams()
	if raw, ok := request.GetArguments()["params"].([]any); ok {
		params = nil
		for _, p := range raw {
			if v := strings.TrimSpace(fmt.Sprintf("%v", p)); v != "" {
				params = append(params, v)
			}
		}
	}
	if len(params) > maxParams {
		params = params[:maxParams]
	}
	if len(params) == 0 {
		return mcp.NewToolResultError("no parameters to test"), nil
	}

	base, err := url.Parse(rawURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return mcp.NewToolResultError(fmt.Sprintf("invalid http/https url %q", rawURL)), nil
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
	client := guard.Client(timeout)

	payloads := redirect.PayloadsFor(nonceHex())
	var outcomes []redirect.Outcome
	for _, param := range params {
		for _, p := range payloads {
			if ctx.Err() != nil {
				break
			}
			probeURL := injectQuery(base, param, p.Value)
			req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
			if rErr != nil {
				continue
			}
			req.Header.Set("User-Agent", "Cybermes-OpenRedirect/3.5 (Authorized Security Assessment)")
			resp, dErr := client.Do(req)
			if dErr != nil {
				continue
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32*1024))
			_ = resp.Body.Close()
			outcomes = append(outcomes, redirect.Outcome{
				Param:      param,
				Payload:    p.Value,
				StatusCode: resp.StatusCode,
				Location:   resp.Header.Get("Location"),
			})
		}
	}

	verdict := redirect.Evaluate(payloads, outcomes)
	report := &redirectReport{URL: rawURL, Tested: len(outcomes), Confirmed: verdict.Confirmed, Findings: verdict.Findings}
	savedPath := s.saveReconJSON(targetSlug, "redirect.json", "cybermes_open_redirect", rawURL, 0, report)
	return s.renderRedirect(format, report, savedPath)
}

// injectQuery appends param=value to the URL without re-encoding the payload, so
// protocol-relative ("//host") and backslash payloads survive intact.
func injectQuery(base *url.URL, param, value string) string {
	u := *base
	if u.RawQuery == "" {
		u.RawQuery = param + "=" + value
	} else {
		u.RawQuery = u.RawQuery + "&" + param + "=" + value
	}
	return u.String()
}

func (s *Server) renderRedirect(format string, report *redirectReport, savedPath string) (*mcp.CallToolResult, error) {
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
	sb.WriteString(fmt.Sprintf("# 🔀 Open Redirect Test: `%s`\n\n", report.URL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Probes**: `%d` | **Confirmed**: `%v`\n", report.Tested, report.Confirmed))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n", savedPath))
	}
	for _, f := range report.Findings {
		sb.WriteString(fmt.Sprintf("\n- param `%s` [%s/%s] -> `%s`\n", f.Param, f.Kind, f.Strength, f.Location))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

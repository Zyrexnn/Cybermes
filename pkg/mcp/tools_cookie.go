package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"cybermes/pkg/secaudit"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerCookieTools() {
	tool := mcp.NewTool(
		"cybermes_cookie_audit",
		mcp.WithDescription("Audit cookies from a live in-scope URL (one GET, raw Set-Cookie values) or offline from raw set_cookies values: missing Secure/HttpOnly/SameSite, plus session-token strength (length, numeric-only, per-symbol entropy). Offline mode writes no artifact. Live evidence is saved to recon/<slug>/cookie_audit.json."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithString("url", mcp.Description("In-scope URL whose response cookies are audited.")),
		mcp.WithArray("set_cookies", mcp.WithStringItems(), mcp.Description("Raw Set-Cookie values for offline audit (no network).")),
		mcp.WithString("scheme", mcp.Description("Scheme used to decide whether Secure is required (default: https)."), mcp.Enum("https", "http"), mcp.DefaultString("https")),
		mcp.WithNumber("timeout_seconds", mcp.Description("Request timeout in seconds (default: 15)."), mcp.DefaultNumber(15)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleCookieAudit)
}

type cookieAuditReport struct {
	URL     string                 `json:"url,omitempty"`
	Scheme  string                 `json:"scheme"`
	Cookies []secaudit.CookieAudit `json:"cookies"`
}

func (s *Server) handleCookieAudit(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	rawURL := strings.TrimSpace(request.GetString("url", ""))
	var raw []string
	if list, ok := request.GetArguments()["set_cookies"].([]any); ok {
		for _, v := range list {
			if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
				raw = append(raw, s)
			}
		}
	}
	if rawURL == "" && len(raw) == 0 {
		return mcp.NewToolResultError("either 'url' or 'set_cookies' must be provided"), nil
	}
	scheme := strings.ToLower(strings.TrimSpace(request.GetString("scheme", "https")))
	if scheme != "http" {
		scheme = "https"
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))
	timeout := time.Duration(normalizeRateLimit(request.GetInt("timeout_seconds", 15), 15, 45)) * time.Second

	report := &cookieAuditReport{Scheme: scheme}
	savedPath := ""
	if rawURL != "" {
		if u, err := parseHTTPURL(rawURL); err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		} else if u.Scheme == "http" {
			scheme = "http"
			report.Scheme = scheme
		}
		cfg, scopeErr := s.loadAndEnforceRequestScope(rawURL, targetSlug, "GET", "reconnaissance")
		if scopeErr != nil {
			return scopeErr, nil
		}
		defRate, maxRate := cfg.EffectiveRateLimits()
		if maxRate == 0 {
			return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active HTTP requests are disabled"), nil
		}
		guard := s.newHTTPGuard(cfg, targetSlug, "reconnaissance", defRate, false)
		if err := guard.ValidateURL(ctx, rawURL); err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		req.Header.Set("User-Agent", "Cybermes-CookieAudit/3.5 (Authorized Security Assessment)")
		resp, err := guard.Client(timeout).Do(req)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("request failed: %v", err)), nil
		}
		raw = append(raw, resp.Header.Values("Set-Cookie")...)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32*1024))
		_ = resp.Body.Close()
		report.URL = rawURL
	} else {
		report.URL = "offline"
	}

	report.Cookies = secaudit.AuditCookies(raw, scheme)
	if len(raw) > 0 && rawURL != "" {
		savedPath = s.saveReconJSON(targetSlug, "cookie_audit.json", "cybermes_cookie_audit", rawURL, 0, report)
	}
	return s.renderCookieAudit(format, report, savedPath)
}

func (s *Server) renderCookieAudit(format string, report *cookieAuditReport, savedPath string) (*mcp.CallToolResult, error) {
	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"url":                      report.URL,
		"scheme":                   report.Scheme,
		"cookies":                  report.Cookies,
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
	sb.WriteString(fmt.Sprintf("# 🍪 Cookie Audit: `%s`\n\n", report.URL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n\n", savedPath))
	}
	sb.WriteString("| Cookie | Missing Flags | Token |\n| :--- | :--- | :--- |\n")
	for _, c := range report.Cookies {
		var missing []string
		for flag, isMissing := range c.FlagsMissing {
			if isMissing {
				missing = append(missing, flag)
			}
		}
		token := "ok"
		if c.Token.Weak {
			token = "weak: " + c.Token.Reason
		}
		sb.WriteString(fmt.Sprintf("| `%s` | %s | %s |\n", c.Name, strings.Join(missing, ", "), token))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cybermes/pkg/crawl"
	"cybermes/pkg/fuzz"
	"cybermes/pkg/probe"
	"cybermes/pkg/provenance"
	"cybermes/pkg/scope"
	"cybermes/pkg/secaudit"
	"cybermes/pkg/subdomain"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerReconTools() {
	validateScopeTool := mcp.NewTool(
		"cybermes_validate_scope",
		mcp.WithDescription("Verify whether a target URL, domain, or IP address is permitted within the engagement scope definition (scope.yaml)."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target",
			mcp.Required(),
			mcp.Description("Target URL, domain, or IP (e.g. 'https://api.example.com', '192.168.1.50', 'admin.example.com')."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Target slug identifier to locate specific reports/<target_slug>/scope.yaml (optional)."),
		),
		mcp.WithBoolean(
			"auto_create_scope",
			mcp.Description("Automatically generate a scaffold reports/<target_slug>/scope.yaml if missing"),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	httpProbeTool := mcp.NewTool(
		"cybermes_http_probe",
		mcp.WithDescription("Inspect an HTTP/HTTPS service, identify status codes, headers, TLS certificates, and fingerprint backend/frontend technologies. Supports custom authentication headers and cookies."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"target_url",
			mcp.Required(),
			mcp.Description("Full HTTP/HTTPS URL to probe (e.g. 'https://example.com' or 'http://127.0.0.1:8888')."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Target slug for scope enforcement and logging (e.g. 'example_com')."),
		),
		mcp.WithString(
			"headers",
			mcp.Description("Custom HTTP headers as JSON string (e.g. '{\"Authorization\": \"Bearer token\"}') or newline-separated 'Key: Value' pairs."),
		),
		mcp.WithString(
			"cookies",
			mcp.Description("Session cookie string to include in the probe request (e.g. 'session=abc123; role=admin')."),
		),
		mcp.WithBoolean(
			"follow_redirects",
			mcp.Description("Whether to follow HTTP 3xx redirects (default: false)."),
		),
		mcp.WithNumber(
			"timeout_seconds",
			mcp.Description("Request timeout in seconds (default: 10)."),
			mcp.DefaultNumber(10),
		),
		mcp.WithBoolean(
			"prefer_httpx",
			mcp.Description("Attempt to use external httpx binary if available before falling back to native Go (default: true)."),
		),
		mcp.WithBoolean(
			"save_raw",
			mcp.Description("Save raw HTTP request and response to recon/<target_slug>/probe_*.txt for non-lossy evidence (default: true)."),
			mcp.DefaultBool(true),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	reconCrawlTool := mcp.NewTool(
		"cybermes_recon_crawl",
		mcp.WithDescription("Crawl and mine web endpoints, API routes, and JavaScript bundles with Smart Pipe token budgeting. Supports authenticated crawling with session cookies/headers."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"target_url",
			mcp.Required(),
			mcp.Description("Base URL of web application to crawl (e.g. 'https://example.com')."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Target slug directory for saving full output to recon/<target_slug>/katana.txt."),
		),
		mcp.WithString(
			"headers",
			mcp.Description("Custom HTTP headers as JSON string (e.g. '{\"Authorization\": \"Bearer ...\"}') or newline-separated 'Key: Value' pairs."),
		),
		mcp.WithString(
			"cookies",
			mcp.Description("Session cookie string to include in crawl requests (e.g. 'session=abc123')."),
		),
		mcp.WithString(
			"auth_profile",
			mcp.Description("Optional role or username from scope.yaml testing_accounts to inject Authorization token."),
		),
		mcp.WithNumber(
			"depth",
			mcp.Description("Crawl depth level (default: 2)."),
			mcp.DefaultNumber(2),
		),
		mcp.WithNumber(
			"max_endpoints",
			mcp.Description("Maximum top high-signal endpoints to include in the context response (default: 25)."),
			mcp.DefaultNumber(25),
		),
		mcp.WithBoolean(
			"mine_params",
			mcp.Description("Run hidden-parameter discovery over the top crawled endpoints and report findings under param_discovery."),
		),
		mcp.WithArray(
			"params",
			mcp.WithStringItems(),
			mcp.Description("Candidate parameter names for mine_params (falls back to the built-in wordlist)."),
		),
		mcp.WithNumber(
			"mine_endpoints",
			mcp.Description("How many crawled endpoints to test for hidden params (default: 3, max: 10)."),
			mcp.DefaultNumber(3),
		),
		mcp.WithNumber(
			"timeout_seconds",
			mcp.Description("Crawl execution timeout in seconds (default: 30)."),
			mcp.DefaultNumber(30),
		),
		mcp.WithBoolean(
			"prefer_katana",
			mcp.Description("Attempt to use external katana binary if available before falling back to native Go crawler (default: true)."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	subdomainTool := mcp.NewTool(
		"cybermes_subdomain_discovery",
		mcp.WithDescription("Discover subdomains passively using subfinder or native Certificate Transparency logs (crt.sh) with deduplication and scope checking."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"domain",
			mcp.Required(),
			mcp.Description("Base target domain to enumerate (e.g. 'example.com' or 'target.co.id')."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Target slug for logging and scope enforcement (optional)."),
		),
		mcp.WithNumber(
			"timeout_seconds",
			mcp.Description("Discovery timeout in seconds (default: 30)."),
			mcp.DefaultNumber(30),
		),
		mcp.WithBoolean(
			"prefer_subfinder",
			mcp.Description("Attempt to use external subfinder binary before falling back to native Certificate Transparency API (default: true)."),
		),
		mcp.WithBoolean(
			"resolve_dns",
			mcp.Description("Resolve CNAME/A records for each discovered subdomain and save recon/<slug>/dns_records.json (feeds cybermes_takeover_scan)."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default summary list) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	s.mcpServer.AddTool(validateScopeTool, s.handleValidateScope)
	s.mcpServer.AddTool(httpProbeTool, s.handleHttpProbe)
	s.mcpServer.AddTool(reconCrawlTool, s.handleReconCrawl)
	s.mcpServer.AddTool(subdomainTool, s.handleSubdomainDiscovery)
}

func (s *Server) handleValidateScope(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target := strings.TrimSpace(request.GetString("target", ""))
	if target == "" {
		return mcp.NewToolResultError("target parameter is required"), nil
	}

	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), target)
	format := request.GetString("format", "markdown")
	autoCreate := request.GetBool("auto_create_scope", false)

	if autoCreate && targetSlug != "" {
		_, _ = scope.ScaffoldTargetScope(s.cfg.RootDir, targetSlug, target)
	}

	cfg, foundPath, err := scope.FindScopeConfig(s.cfg.RootDir, targetSlug)
	if err != nil && !errors.Is(err, scope.ErrScopeNotFound) {
		s.appendScopeAudit(targetSlug, target, false, "scope_load_error", err.Error())
		return mcp.NewToolResultError(fmt.Sprintf("Scope Guard Error: failed to load scope config: %v", err)), nil
	}
	result := scope.ValidateTarget(target, cfg)
	if targetSlug != "" {
		s.appendScopeAudit(targetSlug, target, result.Allowed, result.MatchedBy, result.Reason)
	}

	if strings.ToLower(format) == "json" {
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to format JSON: %v", err)), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString("# 🎯 Cybermes Scope Guard Validation\n\n")

	statusBadge := "🟢 **IN SCOPE / AUTHORIZED**"
	if !result.Allowed {
		statusBadge = "🔴 **OUT OF SCOPE / BLOCKED**"
	} else if !result.ScopeFound {
		statusBadge = "🟡 **NO SCOPE CONFIGURED (DIRECT OPERATOR AUTHORIZATION)**"
	} else if result.MatchedBy == "dynamic_target_override: true" {
		statusBadge = "🟡 **DYNAMIC OVERRIDE / OPERATOR AUTHORIZATION**"
	} else if result.MatchedBy == "in_scope: *" || result.MatchedBy == "targets: *" {
		statusBadge = "🟡 **WILDCARD ALLOW-ALL (*) / SCOPE UNRESTRICTED**"
	}

	sb.WriteString(fmt.Sprintf("- **Target**: `%s`\n", result.Target))
	sb.WriteString(fmt.Sprintf("- **Recommended Target Slug**: `%s`\n", targetSlug))
	sb.WriteString(fmt.Sprintf("- **Status**: %s\n", statusBadge))
	if foundPath != "" {
		sb.WriteString(fmt.Sprintf("- **Scope File**: `%s`\n", foundPath))
	}
	sb.WriteString(fmt.Sprintf("- **Host**: `%s`\n", result.Host))
	if result.Port != "" {
		sb.WriteString(fmt.Sprintf("- **Port**: `%s`\n", result.Port))
	}
	if result.Path != "" {
		sb.WriteString(fmt.Sprintf("- **Path**: `%s`\n", result.Path))
	}
	if result.MatchedBy != "" {
		sb.WriteString(fmt.Sprintf("- **Rule Matched**: `%s`\n", result.MatchedBy))
	}
	sb.WriteString(fmt.Sprintf("- **Details**: %s\n", result.Reason))

	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleHttpProbe(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetURL := strings.TrimSpace(request.GetString("target_url", ""))
	if targetURL == "" {
		return mcp.NewToolResultError("target_url parameter is required"), nil
	}

	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), targetURL)
	headersRaw := request.GetString("headers", "")
	cookies := strings.TrimSpace(request.GetString("cookies", ""))
	followRedirects := request.GetBool("follow_redirects", false)
	timeoutSec := request.GetInt("timeout_seconds", 10)
	preferHttpx := request.GetBool("prefer_httpx", true)
	saveRaw := request.GetBool("save_raw", true)
	format := request.GetString("format", "markdown")

	cfg, scopeErr := s.loadAndEnforceRequestScope(targetURL, targetSlug, "GET", "reconnaissance")
	if scopeErr != nil {
		return scopeErr, nil
	}
	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active HTTP probing is disabled"), nil
	}

	guard := s.newHTTPGuard(cfg, targetSlug, "reconnaissance", defRate, followRedirects)
	if err := guard.ValidateURL(ctx, targetURL); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	proxyURL := ""
	if preferHttpx {
		if pURL, stopProxy, pErr := guard.StartProxy(time.Duration(timeoutSec) * time.Second); pErr == nil {
			proxyURL = pURL
			defer stopProxy()
		} else {
			preferHttpx = false
		}
	}

	rawDir := ""
	if saveRaw && targetSlug != "" {
		candidateDir := filepath.Join(s.cfg.RootDir, "recon", targetSlug)
		if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), filepath.Join(candidateDir, "probe.txt")) {
			rawDir = candidateDir
		}
	}

	opts := probe.ProbeOptions{
		TargetURL:       targetURL,
		Timeout:         time.Duration(timeoutSec) * time.Second,
		FollowRedirects: followRedirects,
		ToolsDir:        s.cfg.ToolsDir,
		PreferHttpx:     preferHttpx,
		Headers:         parseCustomHeaders(headersRaw),
		Cookies:         cookies,
		SaveRaw:         saveRaw && rawDir != "",
		RawDir:          rawDir,
		HTTPClient:      guard.Client(time.Duration(timeoutSec) * time.Second),
		ProxyURL:        proxyURL,
		RedirectValidator: func(nextURL string) error {
			return guard.ValidateURL(ctx, nextURL)
		},
	}

	result, err := probe.ProbeTarget(ctx, opts)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("HTTP Probe failed: %v", err)), nil
	}

	if result.RawPath != "" {
		if rel, err := filepath.Rel(s.cfg.RootDir, result.RawPath); err == nil {
			result.RawPath = filepath.ToSlash(rel)
			_ = provenance.WriteManifest(s.cfg.RootDir, result.RawPath, provenance.Manifest{
				Tool:           "cybermes_http_probe",
				TargetSlug:     targetSlug,
				TargetURL:      targetURL,
				ResponseOffset: result.ResponseOffset,
				ResponseSHA256: result.ResponseSHA256,
				ElapsedMs:      result.ResponseTimeMs,
			})
		}
	}

	// CORS is judged against the Origin this probe actually sent, so a reflected
	// arbitrary origin can be told apart from a correctly bounded one.
	requestOrigin := ""
	for k, v := range parseCustomHeaders(request.GetString("headers", "")) {
		if strings.EqualFold(k, "Origin") {
			requestOrigin = v
		}
	}
	securityAudit := map[string]any{
		"headers": secaudit.ScoreHeaders(result.Scheme, result.Headers),
		"cookies": secaudit.AuditCookies(result.SetCookies, result.Scheme),
		"cors":    secaudit.AssessCORS(result.Headers, requestOrigin),
	}

	if strings.ToLower(format) == "json" {
		envelope := map[string]any{
			"untrusted_target_content": true,
			"content_security_note":    untrustedTargetContentNote,
			"url":                      result.URL,
			"scheme":                   result.Scheme,
			"host":                     result.Host,
			"port":                     result.Port,
			"status_code":              result.StatusCode,
			"status_text":              result.StatusText,
			"title":                    result.Title,
			"web_server":               result.WebServer,
			"content_type":             result.ContentType,
			"content_length":           result.ContentLength,
			"response_time_ms":         result.ResponseTimeMs,
			"redirect_url":             result.RedirectURL,
			"technologies":             result.Technologies,
			"tls_info":                 result.TLSInfo,
			"headers":                  result.Headers,
			"raw_path":                 result.RawPath,
			"engine_used":              result.EngineUsed,
			"security_audit":           securityAudit,
		}
		data, err := json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to format JSON: %v", err)), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🌐 HTTP Probe Inspection: `%s`\n\n", result.URL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString("| Attribute | Value |\n| :--- | :--- |\n")
	sb.WriteString(fmt.Sprintf("| **Status Code** | `%d %s` |\n", result.StatusCode, result.StatusText))
	if result.Title != "" {
		sb.WriteString(fmt.Sprintf("| **Page Title** | %s |\n", result.Title))
	}
	if result.WebServer != "" {
		sb.WriteString(fmt.Sprintf("| **Web Server** | `%s` |\n", result.WebServer))
	}
	if result.ContentType != "" {
		sb.WriteString(fmt.Sprintf("| **Content Type** | `%s` |\n", result.ContentType))
	}
	sb.WriteString(fmt.Sprintf("| **Response Time** | `%d ms` |\n", result.ResponseTimeMs))
	sb.WriteString(fmt.Sprintf("| **Engine Used** | `%s` |\n", result.EngineUsed))
	if result.RawPath != "" {
		sb.WriteString(fmt.Sprintf("| **Raw Artifact** | `%s` |\n", result.RawPath))
	}

	if len(result.Technologies) > 0 {
		sb.WriteString(fmt.Sprintf("| **Detected Tech** | %s |\n", strings.Join(result.Technologies, ", ")))
	}

	if result.TLSInfo != nil {
		sb.WriteString(fmt.Sprintf("| **TLS Version** | `%s` |\n", result.TLSInfo.Version))
		if result.TLSInfo.CipherSuite != "" {
			sb.WriteString(fmt.Sprintf("| **Cipher Suite** | `%s` |\n", result.TLSInfo.CipherSuite))
		}
		if result.TLSInfo.Issuer != "" {
			sb.WriteString(fmt.Sprintf("| **Certificate Issuer** | `%s` |\n", result.TLSInfo.Issuer))
		}
		if result.TLSInfo.ExpiresAt != "" {
			sb.WriteString(fmt.Sprintf("| **Cert Expiry** | `%s` |\n", result.TLSInfo.ExpiresAt))
		}
	}

	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleReconCrawl(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetURL := strings.TrimSpace(request.GetString("target_url", ""))
	if targetURL == "" {
		return mcp.NewToolResultError("target_url parameter is required"), nil
	}

	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), targetURL)
	headersRaw := request.GetString("headers", "")
	cookies := strings.TrimSpace(request.GetString("cookies", ""))
	authProfile := strings.TrimSpace(request.GetString("auth_profile", ""))
	depth := request.GetInt("depth", 2)
	maxEndpoints := request.GetInt("max_endpoints", 25)
	timeoutSec := request.GetInt("timeout_seconds", 30)
	preferKatana := request.GetBool("prefer_katana", true)
	format := request.GetString("format", "markdown")

	cfg, scopeErr := s.loadAndEnforceRequestScope(targetURL, targetSlug, "GET", "reconnaissance")
	if scopeErr != nil {
		return scopeErr, nil
	}
	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active crawling is disabled"), nil
	}

	headers := parseCustomHeaders(headersRaw)
	if authProfile != "" {
		hName, hVal, _, authErr := resolveAuthProfile(cfg, authProfile)
		if authErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Auth Profile Error: %v", authErr)), nil
		}
		if headers == nil {
			headers = make(map[string]string)
		}
		headers[hName] = hVal
	}

	guard := s.newHTTPGuard(cfg, targetSlug, "reconnaissance", defRate, true)
	if err := guard.ValidateURL(ctx, targetURL); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	proxyURL := ""
	if preferKatana {
		if pURL, stopProxy, pErr := guard.StartProxy(time.Duration(timeoutSec) * time.Second); pErr == nil {
			proxyURL = pURL
			defer stopProxy()
		} else {
			preferKatana = false
		}
	}

	outputDir := filepath.Join(s.cfg.RootDir, "recon", targetSlug)

	opts := crawl.CrawlOptions{
		TargetURL:    targetURL,
		Depth:        depth,
		MaxEndpoints: maxEndpoints,
		Timeout:      time.Duration(timeoutSec) * time.Second,
		ToolsDir:     s.cfg.ToolsDir,
		OutputDir:    outputDir,
		PreferKatana: preferKatana,
		Headers:      headers,
		Cookies:      cookies,
		HTTPClient:   guard.Client(5 * time.Second),
		ProxyURL:     proxyURL,
		RateLimit:    defRate,
		URLValidator: func(vCtx context.Context, nextURL string) error {
			return guard.ValidateURL(vCtx, nextURL)
		},
		RedirectValidator: func(nextURL string) error {
			return guard.ValidateURL(ctx, nextURL)
		},
	}

	result, err := crawl.CrawlTarget(ctx, opts)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Recon Crawl failed: %v", err)), nil
	}

	// Handoff: optionally mine the top crawled endpoints for hidden parameters.
	var paramFindings []fuzz.ParamFinding
	if request.GetBool("mine_params", false) {
		var candidates []string
		if raw, ok := request.GetArguments()["params"].([]any); ok {
			for _, p := range raw {
				if v := strings.TrimSpace(fmt.Sprintf("%v", p)); v != "" {
					candidates = append(candidates, v)
				}
			}
		}
		if len(candidates) == 0 {
			if resolved, wlErr := s.resolveSafeWordlistPath(defaultParamWordlist); wlErr == nil {
				if _, words, rErr := fuzz.ResolveWordlist(resolved, s.cfg.ToolsDir, s.cfg.RootDir); rErr == nil {
					candidates = words
				}
			}
		}
		if len(candidates) > 0 {
			mineEndpoints := normalizeRateLimit(request.GetInt("mine_endpoints", 3), 3, 10)
			paramFindings, _ = s.mineParamsOnEndpoints(ctx, guard, topEndpointURLs(result.TopEndpoints, targetURL), candidates, mineEndpoints)
		}
	}

	if result.SavedFilePath != "" {
		if rel, relErr := filepath.Rel(s.cfg.RootDir, result.SavedFilePath); relErr == nil {
			relSlash := filepath.ToSlash(rel)
			_ = provenance.WriteManifest(s.cfg.RootDir, relSlash, provenance.Manifest{
				Tool:       "cybermes_recon_crawl",
				TargetSlug: targetSlug,
				TargetURL:  targetURL,
				ElapsedMs:  result.DurationMs,
			})
		}
	}

	if strings.ToLower(format) == "json" {
		envelope := map[string]any{
			"untrusted_target_content": true,
			"content_security_note":    untrustedTargetContentNote,
			"target_url":               result.TargetURL,
			"total_endpoints_found":    result.TotalEndpointsFound,
			"top_endpoints":            result.TopEndpoints,
			"param_discovery":          paramFindings,
			"saved_file_path":          result.SavedFilePath,
			"engine_used":              result.EngineUsed,
			"duration_ms":              result.DurationMs,
		}
		data, err := json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to format JSON: %v", err)), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🕷️ Recon Crawl Discovery: `%s`\n\n", result.TargetURL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Total Endpoints Found**: `%d`\n", result.TotalEndpointsFound))
	sb.WriteString(fmt.Sprintf("- **Displayed High-Signal Endpoints**: `%d`\n", len(result.TopEndpoints)))
	sb.WriteString(fmt.Sprintf("- **Engine Used**: `%s` (Completed in %d ms)\n", result.EngineUsed, result.DurationMs))
	if result.SavedFilePath != "" {
		sb.WriteString(fmt.Sprintf("- **Full Raw Output Preserved**: `%s`\n", result.SavedFilePath))
	}
	sb.WriteString("\n### 🎯 Top High-Signal Endpoints (Ranked by Smart Pipe)\n\n")
	sb.WriteString("| Score | Endpoint / Route |\n| :---: | :--- |\n")

	for _, ep := range result.TopEndpoints {
		sb.WriteString(fmt.Sprintf("| `%d` | `%s` |\n", ep.Score, ep.Text))
	}

	if result.TotalEndpointsFound > len(result.TopEndpoints) {
		sb.WriteString(fmt.Sprintf("\n> 💡 *Note: Remaining %d lower-entropy endpoints filtered to preserve token economy. Full list saved in disk.*",
			result.TotalEndpointsFound-len(result.TopEndpoints)))
	}

	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleSubdomainDiscovery(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	domain := strings.TrimSpace(request.GetString("domain", ""))
	if domain == "" {
		return mcp.NewToolResultError("domain parameter is required"), nil
	}

	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), domain)
	timeoutSec := request.GetInt("timeout_seconds", 30)
	preferSubfinder := request.GetBool("prefer_subfinder", true)
	format := request.GetString("format", "markdown")
	resolveDNS := request.GetBool("resolve_dns", false)

	// Resolve-only path: when DNS enrichment is requested and discovery output already
	// exists, reuse it instead of issuing discovery traffic again (non-lossy handoff).
	if resolveDNS {
		if _, statErr := os.Stat(filepath.Join(s.cfg.RootDir, "recon", targetSlug, "subdomains.txt")); statErr == nil {
			return s.handleResolveSubdomains(ctx, request)
		}
	}

	if _, scopeErr := s.loadAndEnforceRequestScope(domain, targetSlug, "GET", "reconnaissance"); scopeErr != nil {
		return scopeErr, nil
	}

	opts := subdomain.SubdomainOptions{
		Domain:          domain,
		Timeout:         time.Duration(timeoutSec) * time.Second,
		ToolsDir:        s.cfg.ToolsDir,
		PreferSubfinder: preferSubfinder,
	}

	res, err := subdomain.DiscoverSubdomains(ctx, opts)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Subdomain discovery failed: %v", err)), nil
	}

	// Non-lossy persistence to recon/<targetSlug>/subdomains.txt (0600) + provenance manifest (F-15)
	savedRel := ""
	if targetSlug != "" {
		rel := filepath.ToSlash(filepath.Join("recon", targetSlug, "subdomains.txt"))
		abs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(rel))
		if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), abs) {
			if err := os.MkdirAll(filepath.Dir(abs), 0755); err == nil {
				content := strings.Join(res.Subdomains, "\n")
				if content != "" {
					content += "\n"
				}
				if err := os.WriteFile(abs, []byte(content), 0600); err == nil {
					_ = os.Chmod(abs, 0600)
					savedRel = rel
					_ = provenance.WriteManifest(s.cfg.RootDir, rel, provenance.Manifest{
						Tool:       "cybermes_subdomain_discovery",
						TargetSlug: targetSlug,
						TargetURL:  domain,
						ElapsedMs:  res.DurationMs,
					})
				}
			}
		}
	}

	var dnsRecords []subdomain.DNSRecord
	dnsSavedPath := ""
	if resolveDNS && len(res.Subdomains) > 0 {
		dnsRecords, dnsSavedPath = s.resolveSubdomainDNS(ctx, targetSlug, res.Subdomains)
	}

	if strings.ToLower(format) == "json" {
		out := map[string]any{
			"domain":      res.Domain,
			"total_found": res.TotalFound,
			"subdomains":  res.Subdomains,
			"engine_used": res.EngineUsed,
			"duration_ms": res.DurationMs,
			"saved_path":  savedRel,
		}
		if resolveDNS {
			out["dns_records"] = dnsRecords
			out["dns_saved_path"] = dnsSavedPath
			out["next_tool"] = subdomainNextTool
		}
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to format JSON: %v", err)), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🔍 Subdomain Discovery: `%s`\n\n", res.Domain))
	sb.WriteString(fmt.Sprintf("- **Total Subdomains Discovered**: `%d`\n", res.TotalFound))
	sb.WriteString(fmt.Sprintf("- **Engine Used**: `%s` (Completed in %d ms)\n", res.EngineUsed, res.DurationMs))
	if savedRel != "" {
		sb.WriteString(fmt.Sprintf("- **Full Raw Artifact**: `%s`\n", savedRel))
	}
	if resolveDNS && dnsSavedPath != "" {
		sb.WriteString(fmt.Sprintf("- **DNS Records Artifact**: `%s` (`%d` resolved; next: `%s`)\n", dnsSavedPath, len(dnsRecords), subdomainNextTool))
	}
	sb.WriteString("\n")

	if len(res.Subdomains) == 0 {
		sb.WriteString("ℹ️ No active subdomains discovered for this target.\n")
		return mcp.NewToolResultText(sb.String()), nil
	}

	sb.WriteString("| # | Subdomain Host |\n| :---: | :--- |\n")
	for i, sub := range res.Subdomains {
		sb.WriteString(fmt.Sprintf("| `%d` | `%s` |\n", i+1, sub))
	}

	return mcp.NewToolResultText(sb.String()), nil
}

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cybermes/pkg/fuzz"
	"cybermes/pkg/provenance"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerFuzzTools() {
	fuzzTool := mcp.NewTool(
		"cybermes_fuzz_endpoints",
		mcp.WithDescription("Fuzz web application routes, hidden endpoints, and API paths using ffuf or native concurrent Go worker pool with rate limiting and Scope Guard enforcement."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"target_url",
			mcp.Required(),
			mcp.Description("Target base URL to fuzz (e.g. 'https://api.example.com' or 'http://127.0.0.1:8888')."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Target slug for logging and scope enforcement (optional)."),
		),
		mcp.WithString(
			"wordlist",
			mcp.Description("Custom wordlist path or built-in filename in tools/wordlists/ (e.g. 'common.txt', 'api-endpoints.txt'). Defaults to common.txt."),
		),
		mcp.WithString(
			"extensions",
			mcp.Description("Comma-separated file extensions to append to wordlist items (e.g. '.json,.php,.env,.bak')."),
		),
		mcp.WithString(
			"status_codes",
			mcp.Description("Comma-separated HTTP status codes to match (default: '200,204,301,302,307,401,403,405')."),
			mcp.DefaultString("200,204,301,302,307,401,403,405"),
		),
		mcp.WithString(
			"headers",
			mcp.Description("Custom HTTP headers as JSON string (e.g. '{\"Authorization\": \"Bearer token\"}') or newline-separated 'Key: Value' pairs."),
		),
		mcp.WithString(
			"cookies",
			mcp.Description("Session cookie string to include in fuzzing requests (e.g. 'session=abc123')."),
		),
		mcp.WithString(
			"auth_profile",
			mcp.Description("Optional role or username from scope.yaml testing_accounts to inject Authorization token."),
		),
		mcp.WithString(
			"method",
			mcp.Description("HTTP method to use for fuzzing requests (default: GET)."),
			mcp.Enum("GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS"),
			mcp.DefaultString("GET"),
		),
		mcp.WithString(
			"body",
			mcp.Description("Optional request body for POST/PUT/PATCH fuzzing requests."),
		),
		mcp.WithBoolean(
			"auto_calibrate",
			mcp.Description("Enable baseline soft-404 auto-calibration to suppress false-positive wildcard responses (default: true)."),
			mcp.DefaultBool(true),
		),
		mcp.WithBoolean(
			"recursion",
			mcp.Description("Enable bounded directory recursion into discovered paths (default: false)."),
			mcp.DefaultBool(false),
		),
		mcp.WithNumber(
			"recursion_depth",
			mcp.Description("Maximum recursion depth when recursion is enabled (default: 1, max: 3)."),
			mcp.DefaultNumber(1),
		),
		mcp.WithString(
			"param_wordlist",
			mcp.Description("Optional query parameter wordlist filename in tools/wordlists/ (e.g. 'burp-parameter-names.txt') or path inside workspace root."),
		),
		mcp.WithNumber(
			"rate_limit",
			mcp.Description("Maximum requests per second (safe default: 10, max: 25)."),
			mcp.DefaultNumber(10),
		),
		mcp.WithNumber(
			"timeout_seconds",
			mcp.Description("Fuzz execution timeout in seconds (default: 30)."),
			mcp.DefaultNumber(30),
		),
		mcp.WithBoolean(
			"prefer_ffuf",
			mcp.Description("Attempt to use external ffuf binary before falling back to native Go concurrent fuzzer (default: true)."),
		),
		mcp.WithNumber(
			"max_results",
			mcp.Description("Maximum number of matches to show in response summary (default: 30). Full raw matches are always saved to recon/<slug>/fuzz.txt."),
			mcp.DefaultNumber(30),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default summary table) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	s.mcpServer.AddTool(fuzzTool, s.handleFuzzEndpoints)
}

func (s *Server) handleFuzzEndpoints(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetURL := strings.TrimSpace(request.GetString("target_url", ""))
	if targetURL == "" {
		return mcp.NewToolResultError("target_url parameter is required"), nil
	}

	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), targetURL)
	wordlist := strings.TrimSpace(request.GetString("wordlist", ""))
	extensionsRaw := strings.TrimSpace(request.GetString("extensions", ""))
	statusCodesRaw := strings.TrimSpace(request.GetString("status_codes", "200,204,301,302,307,401,403,405"))
	headersRaw := request.GetString("headers", "")
	cookies := strings.TrimSpace(request.GetString("cookies", ""))
	authProfile := strings.TrimSpace(request.GetString("auth_profile", ""))
	method := strings.ToUpper(strings.TrimSpace(request.GetString("method", "GET")))
	body := request.GetString("body", "")
	autoCalibrate := request.GetBool("auto_calibrate", true)
	recursion := request.GetBool("recursion", false)
	recursionDepth := request.GetInt("recursion_depth", 1)
	if recursionDepth > 3 {
		recursionDepth = 3
	}
	paramWordlist := strings.TrimSpace(request.GetString("param_wordlist", ""))
	requestedRate := request.GetInt("rate_limit", 0)
	timeoutSec := request.GetInt("timeout_seconds", 30)
	preferFfuf := request.GetBool("prefer_ffuf", true)
	displayLimit := request.GetInt("max_results", 30)
	if displayLimit <= 0 {
		displayLimit = 30
	}
	format := request.GetString("format", "markdown")

	cfg, scopeErr := s.loadAndEnforceRequestScope(targetURL, targetSlug, method, "vulnerability_testing")
	if scopeErr != nil {
		return scopeErr, nil
	}
	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active fuzzing is disabled"), nil
	}
	rateLimit := normalizeRateLimit(requestedRate, defRate, maxRate)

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

	if wordlist != "" {
		resolvedWL, wlErr := s.resolveSafeWordlistPath(wordlist)
		if wlErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Wordlist Path Denied: %v", wlErr)), nil
		}
		wordlist = resolvedWL
	}
	if paramWordlist != "" {
		resolvedPWL, wlErr := s.resolveSafeWordlistPath(paramWordlist)
		if wlErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Param Wordlist Path Denied: %v", wlErr)), nil
		}
		paramWordlist = resolvedPWL
	}

	guard := s.newHTTPGuard(cfg, targetSlug, "vulnerability_testing", rateLimit, false)
	if err := guard.ValidateURL(ctx, targetURL); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	proxyURL := ""
	if preferFfuf {
		if pURL, stopProxy, pErr := guard.StartProxy(time.Duration(timeoutSec) * time.Second); pErr == nil {
			proxyURL = pURL
			defer stopProxy()
		} else {
			preferFfuf = false
		}
	}

	var extensions []string
	if extensionsRaw != "" {
		for _, ext := range strings.Split(extensionsRaw, ",") {
			ext = strings.TrimSpace(ext)
			if ext != "" {
				extensions = append(extensions, ext)
			}
		}
	}

	var statusCodes []int
	if statusCodesRaw != "" {
		for _, scStr := range strings.Split(statusCodesRaw, ",") {
			if sc, err := strconv.Atoi(strings.TrimSpace(scStr)); err == nil && sc > 0 {
				statusCodes = append(statusCodes, sc)
			}
		}
	}

	opts := fuzz.FuzzOptions{
		TargetURL:      targetURL,
		WordlistPath:   wordlist,
		Extensions:     extensions,
		StatusCodes:    statusCodes,
		Method:         method,
		Body:           body,
		RateLimit:      rateLimit,
		Timeout:        time.Duration(timeoutSec) * time.Second,
		Headers:        headers,
		Cookies:        cookies,
		ToolsDir:       s.cfg.ToolsDir,
		RootDir:        s.cfg.RootDir,
		PreferFfuf:     preferFfuf,
		MaxResults:     0, // Unlimited in library; save full raw to recon/<slug>/fuzz.txt
		AutoCalibrate:  autoCalibrate,
		Recursion:      recursion,
		RecursionDepth: recursionDepth,
		ParamWordlist:  paramWordlist,
		URLValidator: func(vCtx context.Context, candidate string) error {
			return guard.ValidateURL(vCtx, candidate)
		},
		HTTPClient: guard.Client(4 * time.Second),
		ProxyURL:   proxyURL,
	}

	res, err := fuzz.FuzzEndpoints(ctx, opts)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Endpoint fuzzing failed: %v", err)), nil
	}

	// Persist full raw matches to recon/<targetSlug>/fuzz.txt
	reconBase := filepath.Join(s.cfg.RootDir, "recon")
	rawRelPath := filepath.ToSlash(filepath.Join("recon", targetSlug, "fuzz.txt"))
	rawAbsPath := filepath.Join(s.cfg.RootDir, filepath.FromSlash(rawRelPath))
	if isSafeSubpath(reconBase, rawAbsPath) {
		if err := os.MkdirAll(filepath.Dir(rawAbsPath), 0755); err == nil {
			var rawBuf strings.Builder
			for _, m := range res.Matches {
				line := fmt.Sprintf("%d %dB %dms /%s", m.StatusCode, m.ContentLength, m.ResponseTimeMs, strings.TrimPrefix(m.Path, "/"))
				if m.RedirectURL != "" {
					line += fmt.Sprintf(" -> %s", m.RedirectURL)
				}
				rawBuf.WriteString(line + "\n")
			}
			if err := os.WriteFile(rawAbsPath, []byte(rawBuf.String()), 0600); err == nil {
				_ = os.Chmod(rawAbsPath, 0600)
				res.SavedPath = rawRelPath
				_ = provenance.WriteManifest(s.cfg.RootDir, rawRelPath, provenance.Manifest{
					Tool:       "cybermes_fuzz_endpoints",
					TargetSlug: targetSlug,
					TargetURL:  targetURL,
					ElapsedMs:  res.DurationMs,
				})
			}
		}
	}

	// Slice only the display view; TotalMatched retains full count
	if len(res.Matches) > displayLimit {
		res.Matches = res.Matches[:displayLimit]
	}
	res.Shown = len(res.Matches)

	if strings.ToLower(format) == "json" {
		envelope := map[string]any{
			"untrusted_target_content": true,
			"content_security_note":    untrustedTargetContentNote,
			"target_url":               res.TargetURL,
			"total_probed":             res.TotalProbed,
			"total_matched":            res.TotalMatched,
			"shown":                    res.Shown,
			"saved_path":               res.SavedPath,
			"matches":                  res.Matches,
			"engine_used":              res.EngineUsed,
			"duration_ms":              res.DurationMs,
		}
		data, err := json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to format JSON: %v", err)), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# ⚡ Endpoint Fuzzing Results: `%s`\n\n", res.TargetURL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Total Endpoints Probed**: `%d`\n", res.TotalProbed))
	sb.WriteString(fmt.Sprintf("- **Matched Endpoints**: `%d` (Showing top `%d`)\n", res.TotalMatched, res.Shown))
	if res.SavedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Full Raw Artifact**: `%s` (use `cybermes_read_artifact` to inspect remaining entries)\n", res.SavedPath))
	}
	sb.WriteString(fmt.Sprintf("- **Engine Used**: `%s` (Completed in %d ms)\n\n", res.EngineUsed, res.DurationMs))

	if len(res.Matches) == 0 {
		sb.WriteString("ℹ️ No matched endpoints found matching criteria.\n")
		return mcp.NewToolResultText(sb.String()), nil
	}

	sb.WriteString("| Status Code | Path | Content Length | Response Time | Redirect Location |\n")
	sb.WriteString("| :---: | :--- | :---: | :---: | :--- |\n")

	for _, m := range res.Matches {
		redirectStr := "-"
		if m.RedirectURL != "" {
			redirectStr = fmt.Sprintf("`%s`", m.RedirectURL)
		}
		sb.WriteString(fmt.Sprintf("| `%d` | `/%s` | `%d B` | `%d ms` | %s |\n",
			m.StatusCode, strings.TrimPrefix(m.Path, "/"), m.ContentLength, m.ResponseTimeMs, redirectStr))
	}

	return mcp.NewToolResultText(sb.String()), nil
}

// resolveSafeWordlistPath confines wordlist loading strictly to either:
// 1) a built-in filename inside <ToolsDir>/wordlists/, or
// 2) a file residing inside <RootDir> without path traversal or symlink escape.
func (s *Server) resolveSafeWordlistPath(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	if strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("path traversal ('..') is not allowed in wordlist %q", raw)
	}

	// Bare filename: check tools/wordlists/<name> first
	if !strings.ContainsAny(cleaned, `/\`) && s.cfg.ToolsDir != "" {
		wlDir := filepath.Join(s.cfg.ToolsDir, "wordlists")
		if _, absWL, err := resolveConfinedRelPath(wlDir, cleaned); err == nil {
			return absWL, nil
		}
	}

	// Otherwise, require path confined strictly inside RootDir (or ToolsDir/wordlists)
	if _, absWL, err := resolveConfinedRelPath(s.cfg.RootDir, cleaned); err == nil {
		return absWL, nil
	}
	if s.cfg.ToolsDir != "" {
		wlDir := filepath.Join(s.cfg.ToolsDir, "wordlists")
		if _, absWL, err := resolveConfinedRelPath(wlDir, cleaned); err == nil {
			return absWL, nil
		}
	}
	return "", fmt.Errorf("wordlist %q must be a built-in filename in tools/wordlists/ or a file inside the workspace root", raw)
}

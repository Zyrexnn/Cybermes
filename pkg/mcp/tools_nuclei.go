package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"cybermes/pkg/provenance"
	"github.com/mark3labs/mcp-go/mcp"
)

var validNucleiTemplateIDRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

func (s *Server) validateNucleiTemplateID(templateID string) (string, error) {
	t := strings.TrimSpace(templateID)
	if t == "" {
		return "", nil
	}
	if strings.Contains(t, "..") || filepath.IsAbs(t) || strings.HasPrefix(t, "/") || strings.HasPrefix(t, `\`) {
		return "", fmt.Errorf("invalid template_id %q: traversal and absolute paths are forbidden", templateID)
	}
	if validNucleiTemplateIDRegex.MatchString(t) {
		return t, nil
	}
	// If it contains a slash, only allow relative template files strictly inside templates/
	if strings.Contains(t, "/") && !strings.ContainsAny(t, ";|&`$()<>\"' ") {
		for _, base := range []string{filepath.Join(s.cfg.ToolsDir, "templates"), filepath.Join(s.cfg.RootDir, "templates")} {
			if base == "" {
				continue
			}
			if _, absPath, err := resolveConfinedRelPath(base, t); err == nil {
				return absPath, nil
			}
		}
	}
	return "", fmt.Errorf("invalid template_id %q: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ or reside under templates/", templateID)
}

type NucleiFinding struct {
	TemplateID  string   `json:"template-id"`
	Info        struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description,omitempty"`
		Tags        []string `json:"tags,omitempty"`
		Reference   []string `json:"reference,omitempty"`
	} `json:"info"`
	MatchedAt   string   `json:"matched-at"`
	Type        string   `json:"type"`
	Timestamp   string   `json:"timestamp"`
	CurlCommand string   `json:"curl-command,omitempty"`
	Extracted   []string `json:"extracted-results,omitempty"`
}

func (s *Server) registerNucleiTools() {
	nucleiTool := mcp.NewTool(
		"cybermes_nuclei_scan",
		mcp.WithDescription("Run targeted, non-destructive vulnerability template scans using Nuclei (CVE verification, misconfigurations, exposed panels, auth-bypasses). Includes on-demand dependency detection and rate limiting."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(true),
		mcp.WithIdempotentHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"target_url",
			mcp.Required(),
			mcp.Description("Target URL or endpoint to scan (e.g. 'https://api.example.com' or 'http://127.0.0.1:8888')."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Target slug for logging and scope enforcement (e.g. 'example_com')."),
		),
		mcp.WithString(
			"tags",
			mcp.Description("Comma-separated template tags to execute (e.g. 'cve,auth-bypass,misconfig,exposure,panel')."),
			mcp.DefaultString("cve,auth-bypass,misconfig"),
		),
		mcp.WithString(
			"severity",
			mcp.Description("Filter template severity levels (e.g. 'critical,high,medium' or 'critical,high')."),
			mcp.DefaultString("critical,high,medium"),
		),
		mcp.WithString(
			"template_id",
			mcp.Description("Specific single template ID or CVE ID to verify (e.g. 'cve-2023-46604', 'exposed-panels')."),
		),
		mcp.WithString(
			"headers",
			mcp.Description("Custom HTTP headers as JSON string or newline-separated 'Key: Value' pairs for authenticated scans."),
		),
		mcp.WithString(
			"cookies",
			mcp.Description("Session cookie string to pass to Nuclei requests (e.g. 'session=abc123')."),
		),
		mcp.WithString(
			"auth_profile",
			mcp.Description("Optional role or username from scope.yaml testing_accounts to inject Authorization token without exposing the token."),
		),
		mcp.WithNumber(
			"rate_limit",
			mcp.Description("Maximum requests per second (safe default: 10, max: 25)."),
			mcp.DefaultNumber(10),
		),
		mcp.WithNumber(
			"timeout_seconds",
			mcp.Description("Scan execution timeout in seconds (default: 45)."),
			mcp.DefaultNumber(45),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default summary table) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	s.mcpServer.AddTool(nucleiTool, s.handleNucleiScan)
}

func findNucleiBinary(toolsDir string) string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}

	candidate := filepath.Join(toolsDir, "bin", "nuclei"+ext)
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}

	if p, err := exec.LookPath("nuclei" + ext); err == nil {
		return p
	}
	if p, err := exec.LookPath("nuclei"); err == nil {
		return p
	}

	return ""
}

func getOnDemandInstallInstructions() string {
	switch runtime.GOOS {
	case "windows":
		return "`winget install projectdiscovery.nuclei` or `pdtm -i nuclei` or run `.\\tools\\update_tools.ps1 -IncludeNuclei`"
	case "darwin":
		return "`brew install nuclei` or `pdtm -i nuclei`"
	default:
		return "`pdtm -i nuclei` or `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`"
	}
}

func (s *Server) handleNucleiScan(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetURL := strings.TrimSpace(request.GetString("target_url", ""))
	if targetURL == "" {
		return mcp.NewToolResultError("target_url parameter is required"), nil
	}

	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), targetURL)
	tags := strings.TrimSpace(request.GetString("tags", "cve,auth-bypass,misconfig"))
	severity := strings.TrimSpace(request.GetString("severity", "critical,high,medium"))
	templateID := strings.TrimSpace(request.GetString("template_id", ""))
	headersRaw := request.GetString("headers", "")
	cookies := strings.TrimSpace(request.GetString("cookies", ""))
	authProfile := strings.TrimSpace(request.GetString("auth_profile", ""))
	requestedRate := request.GetInt("rate_limit", 0)
	timeoutSec := request.GetInt("timeout_seconds", 45)
	if timeoutSec <= 0 {
		timeoutSec = 45
	}
	format := request.GetString("format", "markdown")

	cfg, scopeErr := s.loadAndEnforceRequestScope(targetURL, targetSlug, "GET", "vulnerability_testing")
	if scopeErr != nil {
		return scopeErr, nil
	}
	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active Nuclei scanning is disabled"), nil
	}
	rateLimit := normalizeRateLimit(requestedRate, defRate, maxRate)

	if templateID != "" {
		validatedTpl, tplErr := s.validateNucleiTemplateID(templateID)
		if tplErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Template ID Denied: %v", tplErr)), nil
		}
		templateID = validatedTpl
	}

	headers := parseCustomHeaders(headersRaw)
	var authHeaderVal, authTokenEnv string
	if authProfile != "" {
		hName, hVal, envKey, authErr := resolveAuthProfile(cfg, authProfile)
		if authErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Auth Profile Error: %v", authErr)), nil
		}
		authHeaderVal = hVal
		authTokenEnv = envKey
		if headers == nil {
			headers = make(map[string]string)
		}
		headers[hName] = hVal
	}

	guard := s.newHTTPGuard(cfg, targetSlug, "vulnerability_testing", rateLimit, false)
	if err := guard.ValidateURL(ctx, targetURL); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if _, err := guard.ConsumeBudget(); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	nucleiBin := findNucleiBinary(s.cfg.ToolsDir)
	if nucleiBin == "" {
		// Return friendly On-Demand missing dependency guide instead of crashing
		instructions := getOnDemandInstallInstructions()
		msg := fmt.Sprintf("ℹ️ **Nuclei is an Optional / On-Demand Tool** and is not currently installed on this system.\n\n"+
			"To enable automatic CVE and template scanning with Nuclei, install it using:\n"+
			"- **Install Command**: %s\n\n"+
			"💡 *Tip: Cybermes core testing (IDOR, API auth, parameter mining, secrets, and crawling) continues to function normally without Nuclei.*",
			instructions)
		return mcp.NewToolResultText(msg), nil
	}

	proxyURL, stopProxy, proxyErr := guard.StartProxy(time.Duration(timeoutSec) * time.Second)
	if proxyErr != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to start httpguard proxy for Nuclei: %v", proxyErr)), nil
	}
	defer stopProxy()

	args := []string{
		"-u", targetURL,
		"-proxy", proxyURL,
		"-rate-limit", fmt.Sprintf("%d", rateLimit),
		"-silent",
		"-jsonl",
		"-timeout", "10",
		"-duc", // disable update check during active scans
	}

	if templateID != "" {
		args = append(args, "-t", templateID)
	} else {
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		if severity != "" {
			args = append(args, "-severity", severity)
		}
	}
	if cookies != "" {
		hasCookie := false
		for k := range headers {
			if strings.EqualFold(k, "cookie") {
				hasCookie = true
				break
			}
		}
		if !hasCookie {
			args = append(args, "-H", fmt.Sprintf("Cookie: %s", cookies))
		}
	}
	for k, v := range headers {
		if strings.TrimSpace(k) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", strings.TrimSpace(k), strings.TrimSpace(v)))
		}
	}

	cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, nucleiBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	execErr := cmd.Run()
	if execErr != nil && cmdCtx.Err() == context.DeadlineExceeded {
		return mcp.NewToolResultError(fmt.Sprintf("Nuclei scan timed out after %d seconds.", timeoutSec)), nil
	}

	rawOutputStr := redactAuthSecret(stdout.String(), authHeaderVal, authTokenEnv)
	var findings []NucleiFinding
	scanner := bufio.NewScanner(strings.NewReader(rawOutputStr))
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var f NucleiFinding
		if err := json.Unmarshal(line, &f); err == nil && f.TemplateID != "" {
			f.CurlCommand = redactAuthSecret(f.CurlCommand, authHeaderVal, authTokenEnv)
			findings = append(findings, f)
		}
	}

	reconDir := filepath.Join(s.cfg.RootDir, "recon", targetSlug)
	dumpRel := filepath.ToSlash(filepath.Join("recon", targetSlug, "nuclei_output.txt"))
	dumpFile := filepath.Join(reconDir, "nuclei_output.txt")
	if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), dumpFile) {
		if err := os.MkdirAll(reconDir, 0755); err == nil {
			if err := os.WriteFile(dumpFile, []byte(rawOutputStr), 0600); err == nil {
				_ = os.Chmod(dumpFile, 0600)
				_ = provenance.WriteManifest(s.cfg.RootDir, dumpRel, provenance.Manifest{
					Tool:       "cybermes_nuclei_scan",
					TargetSlug: targetSlug,
					TargetURL:  targetURL,
				})
			}
		}
	}

	if strings.ToLower(format) == "json" {
		out := map[string]any{
			"untrusted_target_content": true,
			"content_security_note":    untrustedTargetContentNote,
			"target_url":               targetURL,
			"target_slug":              targetSlug,
			"total_findings":           len(findings),
			"findings":                 findings,
			"raw_dump_file":            dumpRel,
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### 🎯 Nuclei Vulnerability Scan Results: `%s`\n\n", targetURL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Total Templates Triggered**: `%d`\n", len(findings)))
	sb.WriteString(fmt.Sprintf("- **Rate Limit Enforced**: `%d req/s`\n", rateLimit))
	sb.WriteString(fmt.Sprintf("- **Full Output Dump**: `%s`\n\n", dumpRel))

	if len(findings) == 0 {
		sb.WriteString("✅ **No template vulnerabilities detected.** Target is secured against specified tags/CVE checks.\n")
		sb.WriteString(fmt.Sprintf("\n> 💡 *Note: Evaluated tags: `%s` | Severity: `%s`*", tags, severity))
		return mcp.NewToolResultText(sb.String()), nil
	}

	sb.WriteString("| Severity | Template ID | Vulnerability Name | Matched URL |\n")
	sb.WriteString("| :--- | :--- | :--- | :--- |\n")

	for _, f := range findings {
		sevBadge := getSeverityBadge(f.Info.Severity)
		sb.WriteString(fmt.Sprintf("| %s | `%s` | **%s** | `%s` |\n",
			sevBadge, f.TemplateID, f.Info.Name, f.MatchedAt))
	}

	sb.WriteString("\n⚠️ *Action Item: Validate high-signal findings with reproducible evidence before recording to findings/.*")
	return mcp.NewToolResultText(sb.String()), nil
}

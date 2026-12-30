package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cybermes/pkg/takeover"
	"github.com/mark3labs/mcp-go/mcp"
)

const takeoverMaxHosts = 200

func (s *Server) registerTakeoverTools() {
	tool := mcp.NewTool(
		"cybermes_takeover_scan",
		mcp.WithDescription("Detect subdomain takeover risk: resolves each in-scope host's CNAME server-side and flags it only when the CNAME target AND the HTTP response body both match a known 'resource missing' signature (S3, Heroku, GitHub Pages, Azure, Shopify, Fastly, Pantheon, Read the Docs). Hosts come from the hosts argument or recon/<slug>/subdomains.txt. CNAME is never taken from the caller."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithArray("hosts", mcp.WithStringItems(), mcp.Description("Hosts to check (host or host:port). Defaults to recon/<slug>/subdomains.txt when empty.")),
		mcp.WithString("scheme", mcp.Description("Scheme used to fetch each host."), mcp.Enum("https", "http"), mcp.DefaultString("https")),
		mcp.WithNumber("timeout_seconds", mcp.Description("Per-host request timeout in seconds (default: 10, max: 30)."), mcp.DefaultNumber(10)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleTakeoverScan)
}

// takeoverHosts resolves the host list from arguments or recon/<slug>/subdomains.txt.
func (s *Server) takeoverHosts(request mcp.CallToolRequest, targetSlug string) ([]string, error) {
	var hosts []string
	if raw, ok := request.GetArguments()["hosts"].([]any); ok {
		for _, h := range raw {
			if s, ok := h.(string); ok {
				if v := strings.TrimSpace(s); v != "" {
					hosts = append(hosts, v)
				}
			}
		}
	}
	if len(hosts) == 0 && targetSlug != "" {
		path := filepath.Join(s.cfg.RootDir, "recon", targetSlug, "subdomains.txt")
		if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), path) {
			f, err := os.Open(path)
			if err == nil {
				sc := bufio.NewScanner(f)
				for sc.Scan() {
					if v := strings.TrimSpace(sc.Text()); v != "" && !strings.HasPrefix(v, "#") {
						hosts = append(hosts, v)
					}
				}
				_ = f.Close()
			}
		}
	}
	if len(hosts) > takeoverMaxHosts {
		hosts = hosts[:takeoverMaxHosts]
	}
	return hosts, nil
}

func (s *Server) handleTakeoverScan(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	scheme := strings.ToLower(strings.TrimSpace(request.GetString("scheme", "https")))
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	timeoutSec := normalizeRateLimit(request.GetInt("timeout_seconds", 10), 10, 30)
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	hosts, err := s.takeoverHosts(request, targetSlug)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if len(hosts) == 0 {
		return mcp.NewToolResultError("no hosts to scan: pass `hosts` or run cybermes_subdomain_discovery first"), nil
	}

	// Load scope once, fail-closed; every host is validated individually below.
	cfg, scopeErr := s.loadAndEnforceRequestScope("https://"+hosts[0], targetSlug, "GET", "reconnaissance")
	if scopeErr != nil {
		return scopeErr, nil
	}
	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active HTTP requests are disabled"), nil
	}
	guard := s.newHTTPGuard(cfg, targetSlug, "reconnaissance", defRate, false)
	client := guard.Client(time.Duration(timeoutSec) * time.Second)
	resolver := s.takeoverResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	var results []takeover.Result
	vulnerable := 0
	for _, raw := range hosts {
		if ctx.Err() != nil {
			break
		}
		hostport := strings.ToLower(strings.TrimSpace(raw))
		host := hostport
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			host = h
		}
		target := scheme + "://" + hostport
		// Fail closed per host: an out-of-scope or unresolvable host is skipped, never requested.
		if err := guard.ValidateURL(ctx, target); err != nil {
			results = append(results, takeover.Result{Subdomain: host, Reason: "skipped: " + err.Error()})
			continue
		}
		res, err := takeover.Fingerprint(ctx, host, client, target, resolver)
		if err != nil {
			results = append(results, takeover.Result{Subdomain: host, Reason: "error: " + err.Error()})
			continue
		}
		if res.Vulnerable {
			vulnerable++
		}
		results = append(results, *res)
	}

	savedPath := s.saveTakeoverArtifact(targetSlug, results)
	return s.renderTakeoverResult(format, targetSlug, results, vulnerable, savedPath)
}

func (s *Server) saveTakeoverArtifact(targetSlug string, results []takeover.Result) string {
	return s.saveReconJSON(targetSlug, "takeover.json", "cybermes_takeover_scan", targetSlug, 0, results)
}

func (s *Server) renderTakeoverResult(format, targetSlug string, results []takeover.Result, vulnerable int, savedPath string) (*mcp.CallToolResult, error) {
	if format == "json" {
		data, err := json.MarshalIndent(map[string]any{
			"untrusted_target_content": true,
			"content_security_note":    untrustedTargetContentNote,
			"target_slug":              targetSlug,
			"scanned":                  len(results),
			"vulnerable_count":         vulnerable,
			"results":                  results,
			"saved_path":               savedPath,
		}, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🎯 Subdomain Takeover Scan: `%s`\n\n", targetSlug))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Hosts Scanned**: `%d`\n", len(results)))
	sb.WriteString(fmt.Sprintf("- **Potentially Takeovable**: `%d`\n", vulnerable))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n", savedPath))
	}
	if vulnerable == 0 {
		sb.WriteString("\nℹ️ No takeover fingerprint detected.\n")
		return mcp.NewToolResultText(sb.String()), nil
	}
	sb.WriteString("\n| Host | Service | CNAME | Evidence |\n| :--- | :--- | :--- | :--- |\n")
	for _, r := range results {
		if r.Vulnerable {
			sb.WriteString(fmt.Sprintf("| `%s` | %s | `%s` | %s |\n", r.Subdomain, r.Service, r.CNAME, r.Evidence))
		}
	}
	return mcp.NewToolResultText(sb.String()), nil
}

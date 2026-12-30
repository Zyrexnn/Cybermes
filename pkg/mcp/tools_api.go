package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"cybermes/pkg/apiingest"
	"cybermes/pkg/provenance"
	"cybermes/pkg/scope"
	"github.com/mark3labs/mcp-go/mcp"
)

var validPassiveDomainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

func (s *Server) registerAPITools() {
	ingestTool := mcp.NewTool(
		"cybermes_ingest_api",
		mcp.WithDescription("Ingest an OpenAPI 3/Swagger 2 specification (JSON/YAML) or GraphQL introspection schema from a workspace file or scope-guarded URL and save a structured endpoint inventory to recon/<target_slug>/api_inventory.json."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"source",
			mcp.Required(),
			mcp.Description("Schema type: 'openapi' (OpenAPI 3.x / Swagger 2.0 JSON or YAML) or 'graphql' (introspection)."),
			mcp.Enum("openapi", "graphql"),
		),
		mcp.WithString(
			"target_slug",
			mcp.Required(),
			mcp.Description("Target slug for saving recon/<target_slug>/api_inventory.json."),
		),
		mcp.WithString(
			"path",
			mcp.Description("Workspace-relative path to a local OpenAPI/Swagger or GraphQL introspection file."),
		),
		mcp.WithString(
			"url",
			mcp.Description("Scope-guarded HTTP/HTTPS URL to fetch OpenAPI spec (GET) or run GraphQL introspection (POST)."),
		),
		mcp.WithString(
			"auth_profile",
			mcp.Description("Optional auth_profile from scope.yaml testing_accounts when fetching via url."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'json' (default) or 'markdown'."),
			mcp.Enum("json", "markdown"),
			mcp.DefaultString("json"),
		),
	)

	passiveTool := mcp.NewTool(
		"cybermes_passive_urls",
		mcp.WithDescription("Collect passive historical URLs for an in-scope domain using gau/waybackurls if available (or Wayback CDX fallback), filter by Scope Guard, and persist non-lossy output to recon/<target_slug>/passive_urls.txt."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"domain",
			mcp.Required(),
			mcp.Description("Target domain to query passive URL archives for (e.g. 'example.com')."),
		),
		mcp.WithString(
			"target_slug",
			mcp.Description("Optional target slug for saving recon/<target_slug>/passive_urls.txt."),
		),
		mcp.WithNumber(
			"timeout_seconds",
			mcp.Description("Execution timeout in seconds (default: 30)."),
			mcp.DefaultNumber(30),
		),
		mcp.WithBoolean(
			"prefer_external",
			mcp.Description("Try gau or waybackurls binary before Wayback CDX fallback (default: true)."),
			mcp.DefaultBool(true),
		),
		mcp.WithNumber(
			"max_results",
			mcp.Description("Maximum URLs returned in MCP summary (default: 50; full list saved to disk)."),
			mcp.DefaultNumber(50),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	s.mcpServer.AddTool(ingestTool, s.handleIngestAPI)
	s.mcpServer.AddTool(passiveTool, s.handlePassiveURLs)
}

func (s *Server) handleIngestAPI(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	source := strings.ToLower(strings.TrimSpace(request.GetString("source", "")))
	if source != "openapi" && source != "graphql" {
		return mcp.NewToolResultError("source must be 'openapi' or 'graphql'"), nil
	}
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	localPath := strings.TrimSpace(request.GetString("path", ""))
	remoteURL := strings.TrimSpace(request.GetString("url", ""))
	authProfile := strings.TrimSpace(request.GetString("auth_profile", ""))
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	if localPath == "" && remoteURL == "" {
		return mcp.NewToolResultError("either 'path' or 'url' must be provided"), nil
	}

	var rawBytes []byte
	var err error
	if localPath != "" {
		relPath, _, cErr := resolveConfinedRelPath(s.cfg.RootDir, localPath)
		if cErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: %v", cErr)), nil
		}
		if isProtectedWorkspaceSecretPath(relPath) {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: protected path %q", relPath)), nil
		}
		root, rErr := os.OpenRoot(s.cfg.RootDir)
		if rErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to open workspace root: %v", rErr)), nil
		}
		f, oErr := root.Open(relPath)
		if oErr != nil {
			_ = root.Close()
			return mcp.NewToolResultError(fmt.Sprintf("Failed to open file: %v", oErr)), nil
		}
		rawBytes, err = io.ReadAll(io.LimitReader(f, 8*1024*1024+1))
		_ = f.Close()
		_ = root.Close()
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to read file: %v", err)), nil
		}
		if len(rawBytes) > 8*1024*1024 {
			return mcp.NewToolResultError("API schema file exceeds 8 MB safety cap"), nil
		}
	} else {
		method := http.MethodGet
		var bodyReader io.Reader
		if source == "graphql" {
			method = http.MethodPost
			bodyReader = strings.NewReader(apiingest.GraphQLIntrospectionQuery)
		}
		cfg, scopeErr := s.loadAndEnforceRequestScope(remoteURL, targetSlug, method, "reconnaissance")
		if scopeErr != nil {
			return scopeErr, nil
		}
		defRate, maxRate := cfg.EffectiveRateLimits()
		if maxRate == 0 {
			return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'"), nil
		}
		guard := s.newHTTPGuard(cfg, targetSlug, "reconnaissance", defRate, true)
		req, rErr := http.NewRequestWithContext(ctx, method, remoteURL, bodyReader)
		if rErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Invalid URL: %v", rErr)), nil
		}
		if source == "graphql" {
			req.Header.Set("Content-Type", "application/json")
		}
		var authHeaderVal, authTokenEnv string
		if authProfile != "" {
			hName, hVal, envKey, aErr := resolveAuthProfile(cfg, authProfile)
			if aErr != nil {
				return mcp.NewToolResultError(fmt.Sprintf("Auth Profile Error: %v", aErr)), nil
			}
			authHeaderVal = hVal
			authTokenEnv = envKey
			req.Header.Set(hName, hVal)
		}
		resp, doErr := guard.Client(15 * time.Second).Do(req)
		if doErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to fetch API schema: %s", redactAuthSecret(doErr.Error(), authHeaderVal, authTokenEnv))), nil
		}
		defer resp.Body.Close()
		rawBytes, err = io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to read API schema response: %v", err)), nil
		}
	}

	var inv *apiingest.APIInventory
	if source == "openapi" {
		inv, err = apiingest.ParseOpenAPI(rawBytes)
	} else {
		inv, err = apiingest.ParseGraphQLIntrospection(rawBytes)
	}
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("API ingestion failed: %v", err)), nil
	}

	savedRel := filepath.ToSlash(filepath.Join("recon", targetSlug, "api_inventory.json"))
	savedAbs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(savedRel))
	if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), savedAbs) {
		if err := os.MkdirAll(filepath.Dir(savedAbs), 0755); err == nil {
			if encoded, mErr := json.MarshalIndent(inv, "", "  "); mErr == nil {
				if err := os.WriteFile(savedAbs, encoded, 0600); err == nil {
					_ = os.Chmod(savedAbs, 0600)
					_ = provenance.WriteManifest(s.cfg.RootDir, savedRel, provenance.Manifest{
						Tool:       "cybermes_ingest_api",
						TargetSlug: targetSlug,
						TargetURL:  remoteURL,
					})
				}
			}
		}
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# 🧭 API Inventory (%s): `%s`\n\n", strings.ToUpper(inv.Source), targetSlug))
		sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
		sb.WriteString(fmt.Sprintf("- **Total Endpoints**: `%d`\n", inv.Total))
		sb.WriteString(fmt.Sprintf("- **Saved Inventory**: `%s`\n\n", savedRel))
		sb.WriteString("| Method | Endpoint | Parameters |\n| :--- | :--- | :--- |\n")
		for _, ep := range inv.Endpoints {
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` |\n", ep.Method, ep.Path, strings.Join(ep.Parameters, ", ")))
		}
		return mcp.NewToolResultText(sb.String()), nil
	}

	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"target_slug":              targetSlug,
		"saved_path":               savedRel,
		"inventory":                inv,
	}
	outJSON, _ := json.MarshalIndent(payload, "", "  ")
	return mcp.NewToolResultText(string(outJSON)), nil
}

func (s *Server) findPassiveBinary(name string) string {
	if s.cfg.ToolsDir != "" {
		cand := filepath.Join(s.cfg.ToolsDir, "bin", name)
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func (s *Server) handlePassiveURLs(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	domain := strings.TrimSpace(request.GetString("domain", ""))
	if domain == "" {
		return mcp.NewToolResultError("domain parameter is required"), nil
	}
	// Reject CLI argument injection (e.g. "--config=...") and invalid hostnames (I-4).
	if !validPassiveDomainRe.MatchString(domain) || strings.HasPrefix(domain, "-") || strings.Contains(domain, "..") {
		return mcp.NewToolResultError(fmt.Sprintf("invalid domain %q: must be a valid DNS hostname without flags or whitespace", domain)), nil
	}
	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), domain)
	timeoutSec := request.GetInt("timeout_seconds", 30)
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	preferExternal := request.GetBool("prefer_external", true)
	maxResults := request.GetInt("max_results", 50)
	if maxResults <= 0 {
		maxResults = 50
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "markdown")))

	cfg, scopeErr := s.loadAndEnforceRequestScope(domain, targetSlug, "GET", "reconnaissance")
	if scopeErr != nil {
		return scopeErr, nil
	}

	cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	var rawURLs []string
	engineUsed := ""

	if preferExternal {
		if gauBin := s.findPassiveBinary("gau"); gauBin != "" {
			cmd := exec.CommandContext(cmdCtx, gauBin, "--subs", domain)
			var stdout bytes.Buffer
			cmd.Stdout = &stdout
			if err := cmd.Run(); err == nil || stdout.Len() > 0 {
				scanner := bufio.NewScanner(&stdout)
				for scanner.Scan() {
					if u := strings.TrimSpace(scanner.Text()); u != "" {
						rawURLs = append(rawURLs, u)
					}
				}
				engineUsed = "gau"
			}
		}
		if engineUsed == "" {
			if wbBin := s.findPassiveBinary("waybackurls"); wbBin != "" {
				cmd := exec.CommandContext(cmdCtx, wbBin, domain)
				var stdout bytes.Buffer
				cmd.Stdout = &stdout
				if err := cmd.Run(); err == nil || stdout.Len() > 0 {
					scanner := bufio.NewScanner(&stdout)
					for scanner.Scan() {
						if u := strings.TrimSpace(scanner.Text()); u != "" {
							rawURLs = append(rawURLs, u)
						}
					}
					engineUsed = "waybackurls"
				}
			}
		}
	}

	// Native Wayback CDX API fallback
	if engineUsed == "" {
		engineUsed = "wayback_cdx"
		cdxURL := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=txt&fl=original&collapse=urlkey&limit=500", url.QueryEscape(domain))
		req, rErr := http.NewRequestWithContext(cmdCtx, http.MethodGet, cdxURL, nil)
		if rErr == nil {
			client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				scanner := bufio.NewScanner(io.LimitReader(resp.Body, 4*1024*1024))
				for scanner.Scan() {
					if u := strings.TrimSpace(scanner.Text()); u != "" {
						rawURLs = append(rawURLs, u)
					}
				}
			}
		}
	}

	// Deduplicate and filter by scope
	seen := make(map[string]bool)
	filtered := make([]string, 0, len(rawURLs))
	for _, u := range rawURLs {
		if seen[u] {
			continue
		}
		seen[u] = true
		if val := scope.ValidateTarget(u, cfg); val.Allowed {
			filtered = append(filtered, u)
		}
	}
	sort.Strings(filtered)

	savedRel := filepath.ToSlash(filepath.Join("recon", targetSlug, "passive_urls.txt"))
	savedAbs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(savedRel))
	if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), savedAbs) {
		if err := os.MkdirAll(filepath.Dir(savedAbs), 0755); err == nil {
			content := strings.Join(filtered, "\n")
			if content != "" {
				content += "\n"
			}
			if err := os.WriteFile(savedAbs, []byte(content), 0600); err == nil {
				_ = os.Chmod(savedAbs, 0600)
				_ = provenance.WriteManifest(s.cfg.RootDir, savedRel, provenance.Manifest{
					Tool:       "cybermes_passive_urls",
					TargetSlug: targetSlug,
					TargetURL:  domain,
				})
			}
		}
	}

	shown := filtered
	if len(shown) > maxResults {
		shown = shown[:maxResults]
	}

	if format == "json" {
		out := map[string]any{
			"untrusted_target_content": true,
			"content_security_note":    untrustedTargetContentNote,
			"domain":                   domain,
			"target_slug":              targetSlug,
			"engine_used":              engineUsed,
			"total_found":              len(filtered),
			"shown":                    len(shown),
			"saved_path":               savedRel,
			"urls":                     shown,
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🕰️ Passive URL Archive: `%s`\n\n", domain))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Engine Used**: `%s`\n", engineUsed))
	sb.WriteString(fmt.Sprintf("- **Total In-Scope URLs**: `%d` (Showing `%d`)\n", len(filtered), len(shown)))
	sb.WriteString(fmt.Sprintf("- **Full Raw Artifact**: `%s`\n\n", savedRel))
	for _, u := range shown {
		sb.WriteString(fmt.Sprintf("- `%s`\n", u))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

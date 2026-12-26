package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"cybermes/pkg/apiingest"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerGraphQLTools() {
	tool := mcp.NewTool(
		"cybermes_graphql_audit",
		mcp.WithDescription("Audit two GraphQL anti-abuse controls on an in-scope endpoint: alias batching (one request carrying many aliases of __typename, the basis of rate-limit and brute-force bypass) and query depth (a syntactically valid deep query; a full-parse field error means no depth limit was observed). Both are non-destructive single requests. Evidence is saved to recon/<slug>/graphql_audit.json."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithString("url", mcp.Required(), mcp.Description("In-scope GraphQL endpoint URL.")),
		mcp.WithNumber("alias_count", mcp.Description("Number of aliases in the batching probe (default: 25, max: 100)."), mcp.DefaultNumber(25)),
		mcp.WithNumber("depth", mcp.Description("Nesting depth for the depth probe (default: 12, max: 20)."), mcp.DefaultNumber(12)),
		mcp.WithNumber("timeout_seconds", mcp.Description("Execution timeout in seconds (default: 30)."), mcp.DefaultNumber(30)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleGraphQLAudit)
}

type graphqlAuditReport struct {
	URL           string                 `json:"url"`
	AliasCount    int                    `json:"alias_count"`
	Depth         int                    `json:"depth"`
	AliasBatching apiingest.ProbeVerdict `json:"alias_batching"`
	DepthLimit    apiingest.ProbeVerdict `json:"depth_limit"`
}

func (s *Server) handleGraphQLAudit(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	rawURL := strings.TrimSpace(request.GetString("url", ""))
	if rawURL == "" {
		return mcp.NewToolResultError("url parameter is required"), nil
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))
	aliasCount := normalizeRateLimit(request.GetInt("alias_count", 25), 25, 100)
	depth := normalizeRateLimit(request.GetInt("depth", 12), 12, 20)
	timeout := time.Duration(normalizeRateLimit(request.GetInt("timeout_seconds", 30), 30, 60)) * time.Second

	cfg, scopeErr := s.loadAndEnforceRequestScope(rawURL, targetSlug, "POST", "vulnerability_testing")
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

	aliasBody, dErr := s.postGraphQL(ctx, client, rawURL, apiingest.AliasProbe(nonceHex(), aliasCount))
	if dErr != nil {
		return mcp.NewToolResultError(fmt.Sprintf("alias probe failed: %v", dErr)), nil
	}
	depthQuery, depthValue := apiingest.DepthProbe(depth)
	depthBody, dErr := s.postGraphQL(ctx, client, rawURL, depthQuery)
	if dErr != nil {
		return mcp.NewToolResultError(fmt.Sprintf("depth probe failed: %v", dErr)), nil
	}

	report := &graphqlAuditReport{
		URL:           rawURL,
		AliasCount:    aliasCount,
		Depth:         depthValue,
		AliasBatching: apiingest.EvaluateAlias(aliasBody, aliasCount),
		DepthLimit:    apiingest.EvaluateDepth(depthBody, depthValue),
	}
	savedPath := s.saveReconJSON(targetSlug, "graphql_audit.json", "cybermes_graphql_audit", rawURL, 0, report)
	return s.renderGraphQLAudit(format, report, savedPath)
}

func (s *Server) postGraphQL(ctx context.Context, client *http.Client, rawURL, body string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Cybermes-GraphQLAudit/3.5 (Authorized Security Assessment)")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (s *Server) renderGraphQLAudit(format string, report *graphqlAuditReport, savedPath string) (*mcp.CallToolResult, error) {
	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"url":                      report.URL,
		"alias_count":              report.AliasCount,
		"depth":                    report.Depth,
		"alias_batching":           report.AliasBatching,
		"depth_limit":              report.DepthLimit,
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
	sb.WriteString(fmt.Sprintf("# 🧬 GraphQL Audit: `%s`\n\n", report.URL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Alias batching** (%d aliases): `%v` — %s\n", report.AliasCount, report.AliasBatching.Confirmed, report.AliasBatching.Reason))
	sb.WriteString(fmt.Sprintf("- **Depth** (%d): `%v` — %s\n", report.Depth, report.DepthLimit.Confirmed, report.DepthLimit.Reason))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n", savedPath))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

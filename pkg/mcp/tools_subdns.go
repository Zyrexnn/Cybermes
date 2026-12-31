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

	"cybermes/pkg/subdomain"
	"github.com/mark3labs/mcp-go/mcp"
)

const subdomainNextTool = "cybermes_takeover_scan"

// resolveSubdomainDNS enriches discovered subdomains with CNAME/A records and persists
// them, so a takeover scan can run without repeating discovery.
func (s *Server) resolveSubdomainDNS(ctx context.Context, targetSlug string, subs []string) ([]subdomain.DNSRecord, string) {
	if len(subs) == 0 {
		return nil, ""
	}
	resolver := s.subdomainResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	records := subdomain.ResolveRecords(ctx, resolver, subs)
	savedPath := s.saveReconJSON(targetSlug, "dns_records.json", "cybermes_subdomain_discovery", targetSlug, 0, records)
	return records, savedPath
}

// handleResolveSubdomains enriches the stored subdomain list with DNS records.
// It reads recon/<slug>/subdomains.txt, so it performs no discovery traffic of its own.
func (s *Server) handleResolveSubdomains(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	// Fail-closed scope check against the requested domain before any DNS work.
	domain := strings.TrimSpace(request.GetString("domain", ""))
	if domain == "" {
		domain = targetSlug
	}
	if _, scopeErr := s.loadAndEnforceRequestScope("https://"+domain, targetSlug, "GET", "reconnaissance"); scopeErr != nil {
		return scopeErr, nil
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	subPath := filepath.Join(s.cfg.RootDir, "recon", targetSlug, "subdomains.txt")
	if !isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), subPath) {
		return mcp.NewToolResultError("subdomains.txt path is not safe to read"), nil
	}
	f, err := os.Open(subPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("no subdomains.txt for %q; run discovery first: %v", targetSlug, err)), nil
	}
	var subs []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v := strings.TrimSpace(sc.Text()); v != "" && !strings.HasPrefix(v, "#") {
			subs = append(subs, v)
		}
	}
	_ = f.Close()

	records, savedPath := s.resolveSubdomainDNS(ctx, targetSlug, subs)
	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"target_slug":              targetSlug,
		"total_resolved":           len(records),
		"dns_records":              records,
		"dns_saved_path":           savedPath,
		"next_tool":                subdomainNextTool,
	}
	if format == "json" {
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🔎 Subdomain DNS Records: `%s`\n\n", targetSlug))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Resolved**: `%d`\n", len(records)))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Saved**: `%s`\n", savedPath))
	}
	sb.WriteString(fmt.Sprintf("- **Next**: `%s`\n\n", subdomainNextTool))
	sb.WriteString("| Host | CNAME | IPs |\n| :--- | :--- | :--- |\n")
	for _, r := range records {
		sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` |\n", r.Host, r.CNAME, strings.Join(r.IPs, ", ")))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"cybermes/pkg/mailsec"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerMailsecTools() {
	tool := mcp.NewTool(
		"cybermes_email_security",
		mcp.WithDescription("Assess email authentication posture (SPF, DMARC, DKIM) from public DNS TXT records for an in-scope domain. Flags missing records, '+all'/no-all SPF, and p=none DMARC. Read-only DNS recon (no mail is sent). Report saved to recon/<slug>/email_security.json."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("domain", mcp.Required(), mcp.Description("In-scope domain to assess (e.g. 'acme.test').")),
		mcp.WithString("target_slug", mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithArray("dkim_selectors", mcp.WithStringItems(), mcp.Description("DKIM selectors to test (defaults to common ones: default, google, selector1, ...).")),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleEmailSecurity)
}

// txtResolverAdapter adapts the stdlib resolver to mailsec.TXTResolver.
type txtResolverAdapter struct{ r *net.Resolver }

func (a txtResolverAdapter) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return a.r.LookupTXT(ctx, name)
}

func (s *Server) handleEmailSecurity(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	domain := strings.TrimSpace(request.GetString("domain", ""))
	if domain == "" {
		return mcp.NewToolResultError("domain parameter is required"), nil
	}
	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), domain)
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	var selectors []string
	if raw, ok := request.GetArguments()["dkim_selectors"].([]any); ok {
		for _, v := range raw {
			if sel := strings.TrimSpace(fmt.Sprintf("%v", v)); sel != "" {
				selectors = append(selectors, sel)
			}
		}
	}

	if _, scopeErr := s.loadAndEnforceRequestScope("https://"+domain, targetSlug, "GET", "reconnaissance"); scopeErr != nil {
		return scopeErr, nil
	}

	resolver := s.mailsecResolver
	if resolver == nil {
		resolver = txtResolverAdapter{r: net.DefaultResolver}
	}
	report, err := mailsec.Lookup(ctx, resolver, domain, selectors)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("email security lookup failed: %v", err)), nil
	}
	savedPath := ""
	if targetSlug != "" {
		savedPath = s.saveReconJSON(targetSlug, "email_security.json", "cybermes_email_security", domain, 0, report)
	}
	return s.renderMailsec(format, report, savedPath)
}

func (s *Server) renderMailsec(format string, report *mailsec.Report, savedPath string) (*mcp.CallToolResult, error) {
	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"domain":                   report.Domain,
		"spf":                      report.SPF,
		"dmarc":                    report.DMARC,
		"dkim":                     report.DKIM,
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
	sb.WriteString(fmt.Sprintf("# 📧 Email Security: `%s`\n\n", report.Domain))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **SPF**: present=`%v` all=`%s`\n", report.SPF.Present, report.SPF.AllQualifier))
	sb.WriteString(fmt.Sprintf("- **DMARC**: present=`%v` policy=`%s`\n", report.DMARC.Present, report.DMARC.Policy))
	for _, d := range report.DKIM {
		sb.WriteString(fmt.Sprintf("- **DKIM** `%s`: present=`%v`\n", d.Selector, d.Present))
	}
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("\n- **Raw Artifact**: `%s`\n", savedPath))
	}
	if len(report.Findings) > 0 {
		sb.WriteString("\n## Findings\n\n")
		for _, f := range report.Findings {
			sb.WriteString(fmt.Sprintf("- %s\n", f))
		}
	}
	return mcp.NewToolResultText(sb.String()), nil
}

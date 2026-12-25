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

	"cybermes/pkg/report"
	"cybermes/pkg/verify"
	"github.com/mark3labs/mcp-go/mcp"
)

type listFindingsStructured struct {
	TargetSlug string                `json:"target_slug"`
	Total      int                   `json:"total"`
	Returned   int                   `json:"returned"`
	NextCursor string                `json:"next_cursor,omitempty"`
	Findings   []*report.FindingMeta `json:"findings"`
}

func (s *Server) registerReportsTools() {
	aggTool := mcp.NewTool(
		"cybermes_aggregate_report",
		mcp.WithDescription("Aggregate vulnerability findings, PoC scripts, and evidence files for a target (or all targets) into executive SUMMARY.md, metadata.json, report.html, and REPORT_<target>.pdf."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target_slug",
			mcp.Description("Target slug/directory name in reports/ (e.g. 'example_com', '127_0_0_1_8888'). If empty or 'all', aggregates all targets."),
		),
		mcp.WithBoolean(
			"generate_pdf",
			mcp.Description("Whether to automatically render optional REPORT_<target>.pdf via Chrome DevTools Protocol (default: false)."),
			mcp.DefaultBool(false),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default summary table) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	pdfTool := mcp.NewTool(
		"cybermes_generate_pdf",
		mcp.WithDescription("Render pixel-perfect executive PDF and interactive HTML dashboard reports for a target using native Go Chrome DevTools Protocol."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target_slug",
			mcp.Required(),
			mcp.Description("Target slug directory name in reports/ (e.g. 'example_com')."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	listFindingsTool := mcp.NewTool(
		"cybermes_list_findings",
		mcp.WithDescription("List all confirmed vulnerability findings, severity breakdown, and PoC status for a specific engagement target."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithOutputSchema[listFindingsStructured](),
		mcp.WithString(
			"target_slug",
			mcp.Required(),
			mcp.Description("Target slug in reports/ (e.g. 'example_com')."),
		),
		mcp.WithString(
			"cursor",
			mcp.Description("Optional pagination cursor (zero-based offset string returned as next_cursor)."),
		),
		mcp.WithInteger(
			"limit",
			mcp.Description("Maximum number of findings per page (default: 50, max: 500)."),
			mcp.DefaultNumber(50),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	createFindingTool := mcp.NewTool(
		"cybermes_record_finding",
		mcp.WithDescription("Record a verified, reproducible security vulnerability finding directly into the target's structured reports workspace following strict Cybermes AGENTS.md standards."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target_slug",
			mcp.Required(),
			mcp.Description("Target slug directory (e.g. 'example_com')."),
		),
		mcp.WithString(
			"severity",
			mcp.Required(),
			mcp.Description("Vulnerability severity level: 'critical', 'high', 'medium', 'low', 'informational'."),
			mcp.Enum("critical", "high", "medium", "low", "informational"),
		),
		mcp.WithString(
			"title",
			mcp.Required(),
			mcp.Description("Concise vulnerability title (e.g. 'IDOR in Invoice API allows unauthorized document access')."),
		),
		mcp.WithString(
			"endpoint",
			mcp.Required(),
			mcp.Description("Vulnerable URL or endpoint path (e.g. 'GET /api/v1/invoices/{id}')."),
		),
		mcp.WithString(
			"description",
			mcp.Required(),
			mcp.Description("Detailed vulnerability description and technical root cause analysis."),
		),
		mcp.WithString(
			"reproduction_steps",
			mcp.Required(),
			mcp.Description("Step-by-step reproduction guide with raw HTTP requests and responses."),
		),
		mcp.WithString(
			"poc_script",
			mcp.Description("Optional standalone Python/Bash PoC script content."),
		),
		mcp.WithString(
			"remediation",
			mcp.Description("Specific code or architecture remediation advice."),
		),
		mcp.WithString(
			"cvss",
			mcp.Description("Optional CVSS v3.x base score 0.0-10.0 (e.g. '8.1'). Invalid values are rejected."),
		),
		mcp.WithString(
			"cwe",
			mcp.Description("Optional CWE reference (e.g. 'CWE-79' or '79'). Invalid values are rejected."),
		),
		mcp.WithString(
			"filename",
			mcp.Description("Optional custom finding filename (e.g. 'critical_auth_bypass.md'). Must follow clean snake_case without brackets."),
		),
		mcp.WithString(
			"method",
			mcp.Description("Optional HTTP method (e.g. 'GET', 'POST'). Extracted automatically from endpoint prefix if omitted."),
		),
		mcp.WithString(
			"artifact_path",
			mcp.Description("Workspace-relative path to the raw artifact proving this finding (under recon/ or reports/). Required for severity >= medium."),
		),
		mcp.WithString(
			"artifact_sha256",
			mcp.Description("Optional expected SHA-256 hex digest of artifact_path."),
		),
		mcp.WithArray(
			"evidence_quotes",
			mcp.WithStringItems(),
			mcp.Description("Specific verbatim quotes (>=8 chars, non-generic) from artifact_path proving the vulnerability. Required for severity >= medium."),
		),
		mcp.WithBoolean(
			"has_differential",
			mcp.Description("Set to true if differential proof (baseline vs exploit, account A vs B, or timing) has been confirmed."),
			mcp.DefaultBool(false),
		),
		mcp.WithString(
			"confidence_rationale",
			mcp.Description("Optional brief rationale explaining confidence in the proof."),
		),
		mcp.WithString(
			"counterevidence",
			mcp.Description("Optional notes on any contradicting observations or mitigations checked."),
		),
	)

	coverageTool := mcp.NewTool(
		"cybermes_record_coverage",
		mcp.WithDescription("Record positive or negative testing coverage per vulnerability class and endpoint into reports/<target_slug>/coverage.json (upserts by vuln_class + endpoint) and updates SUMMARY.md."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target_slug",
			mcp.Required(),
			mcp.Description("Target slug directory in reports/ (e.g. 'example_com')."),
		),
		mcp.WithString(
			"vuln_class",
			mcp.Required(),
			mcp.Description("Vulnerability class tested (e.g. 'idor', 'sqli', 'ssrf', 'xss', 'auth_bypass')."),
		),
		mcp.WithString(
			"endpoint",
			mcp.Required(),
			mcp.Description("Tested endpoint path or URL (e.g. '/api/invoices/{id}')."),
		),
		mcp.WithString(
			"status",
			mcp.Required(),
			mcp.Description("Coverage outcome: 'tested_clean', 'finding_confirmed', 'blocked', or 'inconclusive'."),
			mcp.Enum("tested_clean", "finding_confirmed", "blocked", "inconclusive"),
		),
		mcp.WithString(
			"notes",
			mcp.Description("Optional concise notes on test payloads, controls observed, or why blocked/inconclusive."),
		),
		mcp.WithString(
			"evidence_path",
			mcp.Description("Optional workspace-relative path to supporting artifact under recon/ or reports/."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'json' or 'markdown' (default: markdown)."),
			mcp.Enum("json", "markdown"),
			mcp.DefaultString("markdown"),
		),
	)

	s.mcpServer.AddTool(aggTool, s.handleAggregateReport)
	s.mcpServer.AddTool(pdfTool, s.handleGeneratePDF)
	s.mcpServer.AddTool(listFindingsTool, s.handleListFindings)
	s.mcpServer.AddTool(createFindingTool, s.handleRecordFinding)
	s.mcpServer.AddTool(coverageTool, s.handleRecordCoverage)
}

func (s *Server) handleAggregateReport(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := strings.TrimSpace(request.GetString("target_slug", ""))
	format := request.GetString("format", "markdown")
	generatePDF := request.GetBool("generate_pdf", false)

	if targetSlug == "" || strings.EqualFold(targetSlug, "all") {
		results, err := report.AggregateAll(s.cfg.ReportsDir)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to aggregate reports: %v", err)), nil
		}

		if format == "json" {
			data, _ := json.MarshalIndent(results, "", "  ")
			return mcp.NewToolResultText(string(data)), nil
		}

		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("### Cybermes Executive Report Aggregator (All Targets: %d)\n\n", len(results)))
		sb.WriteString("| Target | Total Findings | Critical | High | Medium | Low | Info |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, sm := range results {
			sb.WriteString(fmt.Sprintf("| **`%s`** | %d | %d | %d | %d | %d | %d |\n",
				sm.Target, sm.TotalFindings,
				sm.SeveritySummary["CRITICAL"], sm.SeveritySummary["HIGH"],
				sm.SeveritySummary["MEDIUM"], sm.SeveritySummary["LOW"],
				sm.SeveritySummary["INFORMATIONAL"],
			))
		}
		return mcp.NewToolResultText(sb.String()), nil
	}

	targetSlug = sanitizeSlug(targetSlug)
	targetDir := filepath.Join(s.cfg.ReportsDir, targetSlug)
	if _, err := os.Stat(targetDir); os.IsNotExist(err) {
		if err := os.MkdirAll(targetDir, 0755); err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to create target report directory: %v", err)), nil
		}
	}

	summary, artifacts, err := report.AggregateTargetWithPDF(targetDir, generatePDF)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to aggregate target '%s': %v", targetSlug, err)), nil
	}

	if format == "json" {
		responseObj := map[string]interface{}{
			"summary":   summary,
			"artifacts": artifacts,
		}
		data, _ := json.MarshalIndent(responseObj, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### Report Summary: `%s`\n\n", summary.Target))
	sb.WriteString(fmt.Sprintf("- **Total Findings**: `%d`\n", summary.TotalFindings))
	sb.WriteString(fmt.Sprintf("- **Critical**: `%d` | **High**: `%d` | **Medium**: `%d` | **Low**: `%d` | **Info**: `%d`\n",
		summary.SeveritySummary["CRITICAL"], summary.SeveritySummary["HIGH"],
		summary.SeveritySummary["MEDIUM"], summary.SeveritySummary["LOW"],
		summary.SeveritySummary["INFORMATIONAL"],
	))
	sb.WriteString(fmt.Sprintf("- **PoC Scripts**: `%d` standalone script(s)\n\n", len(summary.PoCs)))
	sb.WriteString("#### Generated Artifacts:\n")
	sb.WriteString(fmt.Sprintf("- **Executive Summary**: `reports/%s/SUMMARY.md`\n", summary.Target))
	sb.WriteString(fmt.Sprintf("- **Metadata JSON**: `reports/%s/metadata.json`\n", summary.Target))
	if artifacts != nil && artifacts.HTMLPath != "" {
		sb.WriteString(fmt.Sprintf("- **Interactive Dashboard**: `reports/%s/report.html`\n", summary.Target))
	}
	if artifacts != nil && artifacts.PDFGenerated {
		sb.WriteString(fmt.Sprintf("- **Executive PDF**: `reports/%s/REPORT_%s.pdf`\n", summary.Target, summary.Target))
	} else if artifacts != nil && artifacts.ErrorMessage != "" {
		sb.WriteString(fmt.Sprintf("- **PDF Status**: Not generated (%s)\n", artifacts.ErrorMessage))
	}

	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleGeneratePDF(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug, err := request.RequireString("target_slug")
	if err != nil || strings.TrimSpace(targetSlug) == "" {
		return mcp.NewToolResultError("Missing required parameter: 'target_slug'"), nil
	}

	targetSlug = sanitizeSlug(targetSlug)
	format := request.GetString("format", "markdown")
	targetDir := filepath.Join(s.cfg.ReportsDir, targetSlug)

	if _, err := os.Stat(targetDir); os.IsNotExist(err) {
		return mcp.NewToolResultError(fmt.Sprintf("Report directory for target '%s' does not exist.", targetSlug)), nil
	}

	summary, artifacts, err := report.AggregateTargetWithPDF(targetDir, true)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to generate PDF for '%s': %v", targetSlug, err)), nil
	}

	if format == "json" {
		data, _ := json.MarshalIndent(artifacts, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### PDF & HTML Report Generator: `%s`\n\n", targetSlug))
	sb.WriteString(fmt.Sprintf("- **Total Findings**: `%d`\n", summary.TotalFindings))
	sb.WriteString(fmt.Sprintf("- **HTML Dashboard**: `reports/%s/report.html`\n", targetSlug))

	if artifacts.PDFGenerated {
		sb.WriteString(fmt.Sprintf("- **Executive PDF**: `reports/%s/REPORT_%s.pdf`\n", targetSlug, targetSlug))
		if artifacts.BrowserUsed != "" {
			sb.WriteString(fmt.Sprintf("- **Browser Engine**: `%s`\n", artifacts.BrowserUsed))
		}
		sb.WriteString("\nExecutive PDF and Interactive HTML reports have been compiled successfully.")
	} else {
		sb.WriteString(fmt.Sprintf("- **PDF Status**: Failed (%s)\n", artifacts.ErrorMessage))
		sb.WriteString("\nInteractive HTML dashboard (`report.html`) is available and can be viewed directly.")
	}

	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleListFindings(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug, err := request.RequireString("target_slug")
	if err != nil || strings.TrimSpace(targetSlug) == "" {
		return mcp.NewToolResultError("Missing required parameter: 'target_slug'"), nil
	}

	targetSlug = sanitizeSlug(targetSlug)
	format := request.GetString("format", "markdown")
	targetDir := filepath.Join(s.cfg.ReportsDir, targetSlug)

	if _, err := os.Stat(targetDir); os.IsNotExist(err) {
		return mcp.NewToolResultError(fmt.Sprintf("Report directory for target '%s' does not exist.", targetSlug)), nil
	}

	summary, err := report.AggregateTarget(targetDir)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to parse findings for '%s': %v", targetSlug, err)), nil
	}

	limit := request.GetInt("limit", 50)
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := 0
	if cursorStr := strings.TrimSpace(request.GetString("cursor", "")); cursorStr != "" {
		if parsed, parseErr := strconv.Atoi(cursorStr); parseErr == nil && parsed >= 0 {
			offset = parsed
		}
	}

	total := len(summary.Findings)
	var page []*report.FindingMeta
	if offset < total {
		end := offset + limit
		if end > total {
			end = total
		}
		page = summary.Findings[offset:end]
	} else {
		page = []*report.FindingMeta{}
	}
	nextCursor := ""
	if offset+len(page) < total {
		nextCursor = strconv.Itoa(offset + len(page))
	}

	structured := listFindingsStructured{
		TargetSlug: targetSlug,
		Total:      total,
		Returned:   len(page),
		NextCursor: nextCursor,
		Findings:   page,
	}

	if format == "json" {
		data, _ := json.MarshalIndent(structured, "", "  ")
		return mcp.NewToolResultStructured(structured, string(data)), nil
	}

	if total == 0 {
		return mcp.NewToolResultStructured(structured, fmt.Sprintf("No confirmed findings recorded yet for target `%s`.", targetSlug)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### Confirmed Findings for Target: `%s` (Showing %d of %d)\n\n", targetSlug, len(page), total))
	sb.WriteString("| Severity | Title | Proof Strength | Vulnerable Endpoint | File |\n")
	sb.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")

	for _, f := range page {
		sevBadge := getSeverityBadge(f.Severity)
		verifStatus := f.VerificationStatus
		if verifStatus == "" {
			verifStatus = "unverified"
		}
		sb.WriteString(fmt.Sprintf("| %s | **%s** | PoE %d/4 (`%s`) | `%s` | `%s` |\n",
			sevBadge, f.Title, f.PoELevel, verifStatus, f.Endpoint, f.FileName))
	}
	if nextCursor != "" {
		sb.WriteString(fmt.Sprintf("\n📄 *More findings available — pass `cursor: %q` to fetch the next page.*\n", nextCursor))
	}

	return mcp.NewToolResultStructured(structured, sb.String()), nil
}

func (s *Server) handleRecordFinding(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug, err := request.RequireString("target_slug")
	if err != nil {
		return mcp.NewToolResultError("Missing 'target_slug'"), nil
	}
	severity, err := request.RequireString("severity")
	if err != nil {
		return mcp.NewToolResultError("Missing 'severity'"), nil
	}
	title, err := request.RequireString("title")
	if err != nil {
		return mcp.NewToolResultError("Missing 'title'"), nil
	}
	endpoint, err := request.RequireString("endpoint")
	if err != nil {
		return mcp.NewToolResultError("Missing 'endpoint'"), nil
	}
	description, err := request.RequireString("description")
	if err != nil {
		return mcp.NewToolResultError("Missing 'description'"), nil
	}
	reproSteps, err := request.RequireString("reproduction_steps")
	if err != nil {
		return mcp.NewToolResultError("Missing 'reproduction_steps'"), nil
	}

	pocScript := request.GetString("poc_script", "")
	remediation := request.GetString("remediation", "Implement strict authorization checks and validate user access permissions.")

	cvss, err := report.ValidateCVSSScore(request.GetString("cvss", ""))
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Invalid 'cvss': %v", err)), nil
	}
	cwe, err := report.NormalizeCWE(request.GetString("cwe", ""))
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Invalid 'cwe': %v", err)), nil
	}

	targetSlug = sanitizeSlug(targetSlug)
	if targetSlug == "" {
		return mcp.NewToolResultError("Invalid 'target_slug': sanitized slug cannot be empty"), nil
	}
	severity = strings.ToLower(strings.TrimSpace(severity))

	if severity == "informational" || severity == "info" {
		return mcp.NewToolResultError("Informational notices and non-vulnerability observations must be logged via 'cybermes_record_evidence' into 'evidence/recon_notes.md' per AGENTS.md directives."), nil
	}

	targetDir := filepath.Join(s.cfg.ReportsDir, targetSlug)
	findingsDir := filepath.Join(targetDir, "findings")
	pocsDir := filepath.Join(targetDir, "pocs")
	evidenceDir := filepath.Join(targetDir, "evidence")

	for _, dir := range []string{findingsDir, pocsDir, evidenceDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to create directory %s: %v", dir, err)), nil
		}
	}

	methodArg := strings.ToUpper(strings.TrimSpace(request.GetString("method", "")))
	if methodArg == "" {
		methodArg, _ = report.ExtractMethodAndEndpoint("", endpoint)
	}

	// Deduplication gate: 3-axis SHA-256 fingerprint (method + normalized path + sorted params)
	// with fallback to legacy title+endpoint key.
	if dupPath, err := report.FindDuplicateByFingerprint(findingsDir, methodArg, endpoint); err == nil && dupPath != "" {
		rel, _ := filepath.Rel(s.cfg.RootDir, dupPath)
		return mcp.NewToolResultText(fmt.Sprintf("Finding already recorded (fingerprint match), skipping duplicate:\n- **Existing File**: `%s`\n- **Target**: `%s`\n- **Summary**: `reports/%s/SUMMARY.md`",
			rel, targetSlug, targetSlug)), nil
	}
	if dupPath, err := report.FindDuplicateFinding(findingsDir, title, endpoint); err == nil && dupPath != "" {
		rel, _ := filepath.Rel(s.cfg.RootDir, dupPath)
		return mcp.NewToolResultText(fmt.Sprintf("Finding already recorded, skipping duplicate:\n- **Existing File**: `%s`\n- **Target**: `%s`\n- **Summary**: `reports/%s/SUMMARY.md`",
			rel, targetSlug, targetSlug)), nil
	}

	vulnSlug := sanitizeSlug(title)
	if len(vulnSlug) > 40 {
		vulnSlug = vulnSlug[:40]
	}

	customFileName := strings.TrimSpace(request.GetString("filename", ""))
	findingFileName := customFileName
	if findingFileName == "" {
		findingFileName = fmt.Sprintf("%s_%s.md", severity, vulnSlug)
	}

	if err := report.ValidateFindingFilename(findingFileName); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	// Evidence Verification Gate (PoE 0-4):
	// medium, high, critical MUST pass verify.VerifyArtifact with Verified == true (PoE >= 2).
	// low may be recorded without artifact/quotes (marked poe_level <= 1, unverified).
	artifactPath := strings.TrimSpace(request.GetString("artifact_path", ""))
	artifactSHA := strings.TrimSpace(request.GetString("artifact_sha256", ""))
	evidenceQuotes := extractStringListArg(request, "evidence_quotes")
	hasDiff := request.GetBool("has_differential", false)
	confRationale := strings.TrimSpace(request.GetString("confidence_rationale", ""))
	counterevidence := strings.TrimSpace(request.GetString("counterevidence", ""))

	requiresVerification := severity == "medium" || severity == "high" || severity == "critical"
	poeLevel := 0
	verificationStatus := "unverified"
	verifiedArtPath := ""
	verifiedArtSHA := ""

	if artifactPath != "" || requiresVerification {
		if artifactPath == "" || len(evidenceQuotes) == 0 {
			if requiresVerification {
				return mcp.NewToolResultError(fmt.Sprintf(
					"Evidence Verification Gate Rejected (%s): findings with severity >= medium require a valid 'artifact_path' (under recon/%s/ or reports/%s/evidence/) and specific 'evidence_quotes' verified via cybermes_verify_evidence. Log unverified observations via 'cybermes_record_evidence' into 'evidence/recon_notes.md'.",
					strings.ToUpper(severity), targetSlug, targetSlug,
				)), nil
			}
		} else {
			// Enforce per-target artifact isolation: artifact_path MUST belong to this targetSlug
			if filepath.IsAbs(artifactPath) {
				return mcp.NewToolResultError("Evidence Verification Gate Rejected: artifact_path must be relative to workspace root"), nil
			}
			absArt := filepath.Join(s.cfg.RootDir, filepath.Clean(artifactPath))
			reconSlugBase := filepath.Join(s.cfg.RootDir, "recon", targetSlug)
			reportsEvBase := filepath.Join(s.cfg.RootDir, "reports", targetSlug, "evidence")
			if !isSafeSubpath(reconSlugBase, absArt) && !isSafeSubpath(reportsEvBase, absArt) {
				return mcp.NewToolResultError(fmt.Sprintf(
					"Evidence Verification Gate Rejected (%s): artifact_path '%s' does not belong to target_slug '%s' (must reside under recon/%s/ or reports/%s/evidence/).",
					strings.ToUpper(severity), artifactPath, targetSlug, targetSlug, targetSlug,
				)), nil
			}

			vRes, vErr := verify.VerifyArtifact(s.cfg.RootDir, verify.EvidenceRequest{
				ArtifactPath:    artifactPath,
				ExpectedSHA256:  artifactSHA,
				Quotes:          evidenceQuotes,
				HasDifferential: hasDiff,
			})
			if vErr != nil {
				if requiresVerification {
					return mcp.NewToolResultError(fmt.Sprintf(
						"Evidence Verification Gate Rejected (%s): %v. Log unverified notes via 'cybermes_record_evidence' into 'evidence/recon_notes.md'.",
						strings.ToUpper(severity), vErr,
					)), nil
				}
			} else if !vRes.Verified || vRes.PoELevel < 2 {
				if requiresVerification {
					return mcp.NewToolResultError(fmt.Sprintf(
						"Evidence Verification Gate Rejected (%s): proof did not verify (PoE %d/4, status=%s: %s). Verify with 'cybermes_verify_evidence' or log unconfirmed notes via 'cybermes_record_evidence' into 'evidence/recon_notes.md'.",
						strings.ToUpper(severity), vRes.PoELevel, vRes.Status, vRes.Reason,
					)), nil
				}
				poeLevel = vRes.PoELevel
				verificationStatus = vRes.Status
				verifiedArtPath = vRes.ArtifactPath
				verifiedArtSHA = vRes.ArtifactSHA256
			} else {
				poeLevel = vRes.PoELevel
				verificationStatus = vRes.Status
				verifiedArtPath = vRes.ArtifactPath
				verifiedArtSHA = vRes.ArtifactSHA256
			}
		}
	}
	if !requiresVerification && poeLevel == 0 && strings.TrimSpace(reproSteps) != "" {
		poeLevel = 1
	}

	findingFilePath := filepath.Join(findingsDir, filepath.Base(findingFileName))

	var doc strings.Builder
	doc.WriteString("---\n")
	doc.WriteString(fmt.Sprintf("title: %q\n", title))
	doc.WriteString(fmt.Sprintf("severity: %s\n", strings.ToUpper(severity)))
	if methodArg != "" {
		doc.WriteString(fmt.Sprintf("method: %s\n", methodArg))
	}
	doc.WriteString(fmt.Sprintf("poe_level: %d\n", poeLevel))
	doc.WriteString(fmt.Sprintf("verification_status: %s\n", verificationStatus))
	if verifiedArtPath != "" {
		doc.WriteString(fmt.Sprintf("artifact_path: %s\n", verifiedArtPath))
	}
	if verifiedArtSHA != "" {
		doc.WriteString(fmt.Sprintf("artifact_sha256: %s\n", verifiedArtSHA))
	}
	if confRationale != "" {
		doc.WriteString(fmt.Sprintf("confidence_rationale: %q\n", confRationale))
	}
	if counterevidence != "" {
		doc.WriteString(fmt.Sprintf("counterevidence: %q\n", counterevidence))
	}
	doc.WriteString("---\n\n")
	doc.WriteString(fmt.Sprintf("# %s\n\n", title))
	doc.WriteString(fmt.Sprintf("- **Severity**: %s\n", strings.ToUpper(severity)))
	doc.WriteString(fmt.Sprintf("- **Endpoint**: `%s`\n", endpoint))
	doc.WriteString(fmt.Sprintf("- **Proof Strength**: PoE %d/4 (`%s`)\n", poeLevel, verificationStatus))
	if cvss != "" {
		doc.WriteString(fmt.Sprintf("- **CVSS**: %s\n", cvss))
	}
	if cwe != "" {
		doc.WriteString(fmt.Sprintf("- **CWE**: %s\n", cwe))
	}
	doc.WriteString(fmt.Sprintf("- **Date**: %s\n\n", time.Now().Format("2006-01-02")))
	doc.WriteString("## Description\n\n")
	doc.WriteString(description + "\n\n")
	doc.WriteString("## Steps to Reproduce\n\n")
	doc.WriteString(reproSteps + "\n\n")

	if pocScript != "" {
		pocFileName := fmt.Sprintf("poc_%s.py", vulnSlug)
		pocFilePath := filepath.Join(pocsDir, pocFileName)
		if err := os.WriteFile(pocFilePath, []byte(pocScript), 0644); err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Failed to write PoC script: %v", err)), nil
		}
		doc.WriteString("## Proof of Concept\n\n")
		doc.WriteString(fmt.Sprintf("Standalone script: [`pocs/%s`](../pocs/%s)\n\n", pocFileName, pocFileName))
	}

	doc.WriteString("## Remediation\n\n")
	doc.WriteString(remediation + "\n")

	if err := os.WriteFile(findingFilePath, []byte(doc.String()), 0644); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to write finding file: %v", err)), nil
	}

	// Update .finding_index.json for O(1) fingerprint deduplication
	if idx, idxErr := report.LoadFindingIndex(findingsDir); idxErr == nil {
		idx[report.FindingFingerprint(methodArg, endpoint)] = filepath.Base(findingFilePath)
		_ = report.SaveFindingIndex(findingsDir, idx)
	}

	// Auto-aggregate markdown, metadata, and HTML dashboard (zero PDF overhead)
	_, _ = report.AggregateTarget(targetDir)

	return mcp.NewToolResultText(fmt.Sprintf("Finding successfully recorded and aggregated:\n- **File**: `reports/%s/findings/%s`\n- **Target**: `%s`\n- **Severity**: `%s`\n- **Summary**: `reports/%s/SUMMARY.md`\n- **Dashboard**: `reports/%s/report.html`\n- **PDF Deliverable**: Call cybermes_generate_pdf when ready",
		targetSlug, findingFileName, targetSlug, strings.ToUpper(severity), targetSlug, targetSlug)), nil
}

var allowedCoverageStatuses = map[string]bool{
	"tested_clean":      true,
	"finding_confirmed": true,
	"blocked":           true,
	"inconclusive":      true,
}

func (s *Server) handleRecordCoverage(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("Missing required parameter: 'target_slug'"), nil
	}
	vulnClass := strings.ToLower(strings.TrimSpace(request.GetString("vuln_class", "")))
	if vulnClass == "" {
		return mcp.NewToolResultError("Missing required parameter: 'vuln_class'"), nil
	}
	endpoint := strings.TrimSpace(request.GetString("endpoint", ""))
	if endpoint == "" {
		return mcp.NewToolResultError("Missing required parameter: 'endpoint'"), nil
	}
	status := strings.ToLower(strings.TrimSpace(request.GetString("status", "")))
	if !allowedCoverageStatuses[status] {
		return mcp.NewToolResultError(fmt.Sprintf("Invalid coverage status %q: expected tested_clean, finding_confirmed, blocked, or inconclusive", status)), nil
	}
	notes := strings.TrimSpace(request.GetString("notes", ""))
	evidencePath := strings.TrimSpace(request.GetString("evidence_path", ""))
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "markdown")))

	if evidencePath != "" {
		if filepath.IsAbs(evidencePath) {
			return mcp.NewToolResultError("evidence_path must be relative to workspace root (under recon/ or reports/)"), nil
		}
		absEv := filepath.Join(s.cfg.RootDir, filepath.Clean(evidencePath))
		if !isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), absEv) && !isSafeSubpath(filepath.Join(s.cfg.RootDir, "reports"), absEv) {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: evidence_path %q must reside under recon/ or reports/", evidencePath)), nil
		}
		evidencePath = filepath.ToSlash(filepath.Clean(evidencePath))
	}

	targetDir := filepath.Join(s.cfg.ReportsDir, targetSlug)
	covPath := filepath.Join(targetDir, "coverage.json")
	if !isSafeSubpath(s.cfg.ReportsDir, covPath) {
		return mcp.NewToolResultError(fmt.Sprintf("Access Denied: invalid target_slug %q", targetSlug)), nil
	}

	entries, err := report.UpsertCoverage(targetDir, report.CoverageEntry{
		VulnClass:    vulnClass,
		Endpoint:     endpoint,
		Status:       status,
		Notes:        notes,
		EvidencePath: evidencePath,
		UpdatedAt:    time.Now().Format(time.RFC3339),
	})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to record coverage: %v", err)), nil
	}

	// Keep SUMMARY.md, metadata.json, and report.html synchronized with coverage.json
	_, _ = report.AggregateTarget(targetDir)

	if format == "json" {
		data, _ := json.MarshalIndent(map[string]any{
			"target_slug":   targetSlug,
			"total_entries": len(entries),
			"coverage_file": fmt.Sprintf("reports/%s/coverage.json", targetSlug),
			"entries":       entries,
		}, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	return mcp.NewToolResultText(fmt.Sprintf("Coverage recorded:\n- **Target**: `%s`\n- **Vuln Class**: `%s`\n- **Endpoint**: `%s`\n- **Status**: `%s`\n- **Ledger**: `reports/%s/coverage.json` (%d total entries)",
		targetSlug, vulnClass, endpoint, status, targetSlug, len(entries))), nil
}

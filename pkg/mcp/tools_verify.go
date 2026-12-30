package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"cybermes/pkg/verify"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerVerifyTools() {
	verifyTool := mcp.NewTool(
		"cybermes_verify_evidence",
		mcp.WithDescription("Deterministically verify vulnerability claims against a server-signed captured artifact (under recon/) by verifying its HMAC provenance manifest, SHA-256 integrity, specific verbatim quotes (>=8 chars, non-generic), and optional server-computed differential comparison to compute Proof of Exploitation (PoE 0-4)."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target_slug",
			mcp.Description("Optional target slug to restrict artifact verification to recon/<slug>/."),
		),
		mcp.WithString(
			"artifact_path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to the saved raw artifact under recon/ (e.g. 'recon/example_com/http_123.txt'). Free-form notes under reports/ are rejected."),
		),
		mcp.WithString(
			"expected_sha256",
			mcp.Description("Optional expected SHA-256 hex digest of the artifact file to detect tampering or drift."),
		),
		mcp.WithArray(
			"quotes",
			mcp.Required(),
			mcp.WithStringItems(),
			mcp.Description("List of specific verbatim quotes (>=8 chars, non-generic) expected inside the artifact response."),
		),
		mcp.WithString(
			"baseline_artifact",
			mcp.Description("Optional workspace-relative path to a provenanced baseline capture under recon/ for server-computed differential proof (required for PoE 4)."),
		),
		mcp.WithString(
			"probe_artifact",
			mcp.Description("Optional workspace-relative path to the provenanced probe/exploit capture under recon/ (defaults to artifact_path when baseline_artifact is set)."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'json' (default) or 'markdown'."),
			mcp.Enum("json", "markdown"),
			mcp.DefaultString("json"),
		),
	)

	s.mcpServer.AddTool(verifyTool, s.handleVerifyEvidence)

	compareTool := mcp.NewTool(
		"cybermes_compare",
		mcp.WithDescription("Perform server-side differential analysis between two provenanced raw HTTP artifacts under recon/ (baseline vs exploit, or Account A vs Account B) using manifest-derived timing and ignoring volatile headers."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target_slug",
			mcp.Description("Optional target slug to enforce per-target artifact isolation under recon/<slug>/."),
		),
		mcp.WithString(
			"baseline_path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to the provenanced baseline artifact under recon/."),
		),
		mcp.WithString(
			"probe_path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to the provenanced probe/exploit/Account-B artifact under recon/."),
		),
		mcp.WithNumber(
			"timing_threshold_ms",
			mcp.Description("Minimum absolute manifest timing difference in milliseconds to flag differential:timing (default: 1500)."),
			mcp.DefaultNumber(1500),
		),
		mcp.WithString(
			"ignore_headers",
			mcp.Description("Optional comma-separated header names to ignore in addition to defaults (Date, ETag, X-Request-Id, Set-Cookie, CF-Ray, Age)."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'json' (default) or 'markdown'."),
			mcp.Enum("json", "markdown"),
			mcp.DefaultString("json"),
		),
	)

	s.mcpServer.AddTool(compareTool, s.handleCompare)
}

func extractStringListArg(request mcp.CallToolRequest, key string) []string {
	args := request.GetArguments()
	if args == nil {
		return nil
	}
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil
		}
		if strings.HasPrefix(trimmed, "[") {
			var parsed []string
			if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
				return parsed
			}
		}
		lines := strings.Split(trimmed, "\n")
		out := make([]string, 0, len(lines))
		for _, l := range lines {
			if strings.TrimSpace(l) != "" {
				out = append(out, l)
			}
		}
		return out
	default:
		return nil
	}
}

func (s *Server) handleVerifyEvidence(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := strings.TrimSpace(request.GetString("target_slug", ""))
	artifactPath := strings.TrimSpace(request.GetString("artifact_path", ""))
	expectedSHA := strings.TrimSpace(request.GetString("expected_sha256", ""))
	quotes := extractStringListArg(request, "quotes")
	baselineArtifact := strings.TrimSpace(request.GetString("baseline_artifact", ""))
	probeArtifact := strings.TrimSpace(request.GetString("probe_artifact", ""))
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	if artifactPath == "" {
		return mcp.NewToolResultError("artifact_path parameter is required"), nil
	}

	var sanitizedSlug string
	if targetSlug != "" {
		sanitizedSlug = sanitizeSlug(targetSlug)
		if sanitizedSlug == "" {
			return mcp.NewToolResultError(fmt.Sprintf("Invalid target_slug %q: sanitized slug is empty", targetSlug)), nil
		}
		absPath := filepath.Join(s.cfg.RootDir, filepath.Clean(artifactPath))
		reconSlugBase := filepath.Join(s.cfg.RootDir, "recon", sanitizedSlug)
		if !isSafeSubpath(reconSlugBase, absPath) {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: artifact_path '%s' does not belong to target_slug '%s' (must be under recon/%s/)", artifactPath, sanitizedSlug, sanitizedSlug)), nil
		}
	}

	res, err := verify.VerifyArtifact(s.cfg.RootDir, verify.EvidenceRequest{
		ArtifactPath:     artifactPath,
		ExpectedSHA256:   expectedSHA,
		Quotes:           quotes,
		BaselineArtifact: baselineArtifact,
		ProbeArtifact:    probeArtifact,
		TargetSlug:       sanitizedSlug,
	})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Verification Error: %v", err)), nil
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString("# 🔍 Evidence Verification Verdict\n\n")
		sb.WriteString(fmt.Sprintf("- **Verified**: `%v`\n", res.Verified))
		sb.WriteString(fmt.Sprintf("- **PoE Level**: `%d / 4` (`%s`)\n", res.PoELevel, res.Status))
		sb.WriteString(fmt.Sprintf("- **Artifact**: `%s`\n", res.ArtifactPath))
		sb.WriteString(fmt.Sprintf("- **SHA-256**: `%s`\n", res.ArtifactSHA256))
		sb.WriteString(fmt.Sprintf("- **Matched Quotes**: `%d` | **Missing/Rejected**: `%d`\n", len(res.MatchedQuotes), len(res.MissingQuotes)))
		if res.Compare != nil {
			sb.WriteString(fmt.Sprintf("- **Differential Verdict**: `%s` (SHA-256 `%.12s...`)\n", res.Compare.Verdict, res.Compare.VerdictSHA256))
		}
		sb.WriteString(fmt.Sprintf("- **Reason**: %s\n", res.Reason))
		return mcp.NewToolResultText(sb.String()), nil
	}

	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to marshal verify result: %v", err)), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

func (s *Server) handleCompare(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := strings.TrimSpace(request.GetString("target_slug", ""))
	baselinePath := strings.TrimSpace(request.GetString("baseline_path", ""))
	probePath := strings.TrimSpace(request.GetString("probe_path", ""))
	threshold := int64(request.GetFloat("timing_threshold_ms", 1500))
	if threshold <= 0 {
		threshold = 1500
	}
	ignoreRaw := request.GetString("ignore_headers", "")
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	var sanitizedSlug string
	if targetSlug != "" {
		sanitizedSlug = sanitizeSlug(targetSlug)
		if sanitizedSlug == "" {
			return mcp.NewToolResultError(fmt.Sprintf("Invalid target_slug %q: sanitized slug is empty", targetSlug)), nil
		}
	}

	var ignoreList []string
	if strings.TrimSpace(ignoreRaw) != "" {
		for _, part := range strings.Split(ignoreRaw, ",") {
			if h := strings.TrimSpace(part); h != "" {
				ignoreList = append(ignoreList, h)
			}
		}
	}

	out, err := verify.CompareArtifacts(s.cfg.RootDir, baselinePath, probePath, verify.CompareOptions{
		TargetSlug:        sanitizedSlug,
		TimingThresholdMs: threshold,
		IgnoreHeaders:     ignoreList,
	})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Compare error: %v", err)), nil
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString("# ⚖️ Differential Comparison\n\n")
		sb.WriteString(fmt.Sprintf("- **Verdict**: `%s`\n", out.Verdict))
		sb.WriteString(fmt.Sprintf("- **Verdict SHA-256**: `%s`\n", out.VerdictSHA256))
		sb.WriteString(fmt.Sprintf("- **Baseline**: `%s` (Status `%d`, Body SHA-256 `%.12s...`)\n", out.BaselinePath, out.StatusBaseline, out.BodyHashBaseline))
		sb.WriteString(fmt.Sprintf("- **Probe**: `%s` (Status `%d`, Body SHA-256 `%.12s...`)\n", out.ProbePath, out.StatusProbe, out.BodyHashProbe))
		sb.WriteString(fmt.Sprintf("- **Timing Delta (Manifest)**: `%d ms`\n", out.TimingDeltaMs))
		if len(out.ChangedHeaders) > 0 {
			sb.WriteString(fmt.Sprintf("- **Changed Headers**: `%s`\n", strings.Join(out.ChangedHeaders, ", ")))
		}
		sb.WriteString(fmt.Sprintf("- **Summary**: %s\n", out.Summary))
		return mcp.NewToolResultText(sb.String()), nil
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to marshal compare result: %v", err)), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

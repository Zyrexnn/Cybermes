package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"cybermes/pkg/verify"
	"github.com/mark3labs/mcp-go/mcp"
)

type compareResponse struct {
	Verdict          string   `json:"verdict"`
	BaselinePath     string   `json:"baseline_path"`
	ProbePath        string   `json:"probe_path"`
	StatusBaseline   int      `json:"status_baseline"`
	StatusProbe      int      `json:"status_probe"`
	BodyHashBaseline string   `json:"body_hash_baseline"`
	BodyHashProbe    string   `json:"body_hash_probe"`
	TimingDeltaMs    int64    `json:"timing_delta_ms"`
	ChangedHeaders   []string `json:"changed_headers,omitempty"`
	Summary          string   `json:"summary"`
}

func (s *Server) registerVerifyTools() {
	verifyTool := mcp.NewTool(
		"cybermes_verify_evidence",
		mcp.WithDescription("Deterministically verify vulnerability claims against a saved raw artifact (under recon/ or reports/) by checking symlink-safe path containment, SHA-256 integrity, and specific verbatim quotes (>=8 chars, non-generic) to compute Proof of Exploitation (PoE 0-4)."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"target_slug",
			mcp.Description("Optional target slug to restrict artifact verification to recon/<slug>/ or reports/<slug>/."),
		),
		mcp.WithString(
			"artifact_path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to the saved raw artifact under recon/ or reports/ (e.g. 'recon/example_com/http_123.txt')."),
		),
		mcp.WithString(
			"expected_sha256",
			mcp.Description("Optional expected SHA-256 hex digest of the artifact file to detect tampering or drift."),
		),
		mcp.WithArray(
			"quotes",
			mcp.Required(),
			mcp.WithStringItems(),
			mcp.Description("List of specific verbatim quotes (>=8 chars, non-generic) expected inside the artifact."),
		),
		mcp.WithBoolean(
			"has_differential",
			mcp.Description("Set to true if differential proof (baseline vs exploit, account A vs B, or timing) has been established."),
			mcp.DefaultBool(false),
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
		mcp.WithDescription("Perform differential analysis between two saved raw HTTP artifacts (baseline vs exploit, or Account A vs Account B) to detect status, content, or timing differentials while ignoring volatile headers."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"baseline_path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to the baseline artifact under recon/ or reports/."),
		),
		mcp.WithString(
			"probe_path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to the probe/exploit/Account-B artifact under recon/ or reports/."),
		),
		mcp.WithNumber(
			"baseline_elapsed_ms",
			mcp.Description("Optional elapsed response time in milliseconds for the baseline request."),
			mcp.DefaultNumber(0),
		),
		mcp.WithNumber(
			"probe_elapsed_ms",
			mcp.Description("Optional elapsed response time in milliseconds for the probe request."),
			mcp.DefaultNumber(0),
		),
		mcp.WithNumber(
			"timing_threshold_ms",
			mcp.Description("Minimum absolute timing difference in milliseconds to flag differential:timing (default: 1500)."),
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
		// Allow JSON array string or newline-separated quotes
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
	hasDiff := request.GetBool("has_differential", false)
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	if artifactPath == "" {
		return mcp.NewToolResultError("artifact_path parameter is required"), nil
	}

	// If target_slug is provided, verify it sanitizes non-empty and artifact stays inside recon/<slug> or reports/<slug>/evidence
	if targetSlug != "" {
		slug := sanitizeSlug(targetSlug)
		if slug == "" {
			return mcp.NewToolResultError(fmt.Sprintf("Invalid target_slug %q: sanitized slug is empty", targetSlug)), nil
		}
		absPath := filepath.Join(s.cfg.RootDir, filepath.Clean(artifactPath))
		reconSlugBase := filepath.Join(s.cfg.RootDir, "recon", slug)
		reportsEvBase := filepath.Join(s.cfg.RootDir, "reports", slug, "evidence")
		if !isSafeSubpath(reconSlugBase, absPath) && !isSafeSubpath(reportsEvBase, absPath) {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: artifact_path '%s' does not belong to target_slug '%s' (must be under recon/%s/ or reports/%s/evidence/)", artifactPath, slug, slug, slug)), nil
		}
	}

	res, err := verify.VerifyArtifact(s.cfg.RootDir, verify.EvidenceRequest{
		ArtifactPath:    artifactPath,
		ExpectedSHA256:  expectedSHA,
		Quotes:          quotes,
		HasDifferential: hasDiff,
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
		sb.WriteString(fmt.Sprintf("- **Reason**: %s\n", res.Reason))
		return mcp.NewToolResultText(sb.String()), nil
	}

	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to marshal verify result: %v", err)), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

type parsedHTTPResp struct {
	StatusCode int
	Headers    map[string]string
	Body       string
}

func (s *Server) readSafeArtifactBytes(relPath string) (string, []byte, error) {
	relPath = strings.TrimSpace(relPath)
	if relPath == "" {
		return "", nil, fmt.Errorf("artifact path is required")
	}
	if filepath.IsAbs(relPath) {
		return "", nil, fmt.Errorf("artifact path must be relative to workspace root")
	}
	cleanRel := filepath.Clean(relPath)
	absPath := filepath.Join(s.cfg.RootDir, cleanRel)

	reconBase := filepath.Join(s.cfg.RootDir, "recon")
	reportsBase := filepath.Join(s.cfg.RootDir, "reports")
	if !isSafeSubpath(reconBase, absPath) && !isSafeSubpath(reportsBase, absPath) {
		return "", nil, fmt.Errorf("access denied: path %q must reside under recon/ or reports/ without symlink escape", relPath)
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		return "", nil, fmt.Errorf("artifact not accessible: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", nil, fmt.Errorf("artifact path %q must point to a regular file", relPath)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	const maxSize = 16 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return "", nil, err
	}
	if len(data) > maxSize {
		return "", nil, fmt.Errorf("artifact exceeds 16 MB safety limit")
	}
	return filepath.ToSlash(cleanRel), data, nil
}

func parseRawHTTPResponse(content string) parsedHTTPResp {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	respSection := normalized
	if idx := strings.Index(normalized, "--- RESPONSE ---\n"); idx >= 0 {
		respSection = normalized[idx+len("--- RESPONSE ---\n"):]
	}

	res := parsedHTTPResp{
		Headers: make(map[string]string),
	}

	headPart, bodyPart, hasBlank := strings.Cut(respSection, "\n\n")
	if !hasBlank {
		// Might be raw body or headerless response
		lines := strings.Split(respSection, "\n")
		if len(lines) > 0 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(lines[0])), "HTTP/") {
			res.StatusCode = parseHTTPStatusCode(lines[0])
			for _, line := range lines[1:] {
				if k, v, ok := strings.Cut(line, ":"); ok {
					res.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
				}
			}
			return res
		}
		res.Body = respSection
		return res
	}

	lines := strings.Split(headPart, "\n")
	if len(lines) > 0 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(lines[0])), "HTTP/") {
		res.StatusCode = parseHTTPStatusCode(lines[0])
		for _, line := range lines[1:] {
			if k, v, ok := strings.Cut(line, ":"); ok {
				res.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
		res.Body = bodyPart
		return res
	}

	res.Body = respSection
	return res
}

func parseHTTPStatusCode(statusLine string) int {
	fields := strings.Fields(statusLine)
	if len(fields) >= 2 {
		if code, err := strconv.Atoi(fields[1]); err == nil {
			return code
		}
	}
	return 0
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleCompare(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	baselinePath := strings.TrimSpace(request.GetString("baseline_path", ""))
	probePath := strings.TrimSpace(request.GetString("probe_path", ""))
	baseElapsed := int64(request.GetFloat("baseline_elapsed_ms", 0))
	probeElapsed := int64(request.GetFloat("probe_elapsed_ms", 0))
	threshold := int64(request.GetFloat("timing_threshold_ms", 1500))
	if threshold <= 0 {
		threshold = 1500
	}
	ignoreRaw := request.GetString("ignore_headers", "")
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	cleanBase, baseBytes, err := s.readSafeArtifactBytes(baselinePath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Baseline artifact error: %v", err)), nil
	}
	cleanProbe, probeBytes, err := s.readSafeArtifactBytes(probePath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Probe artifact error: %v", err)), nil
	}

	ignored := map[string]struct{}{
		"date":         {},
		"etag":         {},
		"x-request-id": {},
		"set-cookie":   {},
		"cf-ray":       {},
		"age":          {},
	}
	if strings.TrimSpace(ignoreRaw) != "" {
		for _, part := range strings.Split(ignoreRaw, ",") {
			if h := strings.ToLower(strings.TrimSpace(part)); h != "" {
				ignored[h] = struct{}{}
			}
		}
	}

	baseParsed := parseRawHTTPResponse(string(baseBytes))
	probeParsed := parseRawHTTPResponse(string(probeBytes))

	bodyHashBase := sha256Hex(baseParsed.Body)
	bodyHashProbe := sha256Hex(probeParsed.Body)

	// Collect non-ignored header diffs for reporting
	allHeaderKeys := make(map[string]struct{})
	for k := range baseParsed.Headers {
		if _, skip := ignored[k]; !skip {
			allHeaderKeys[k] = struct{}{}
		}
	}
	for k := range probeParsed.Headers {
		if _, skip := ignored[k]; !skip {
			allHeaderKeys[k] = struct{}{}
		}
	}
	var changedHeaders []string
	for k := range allHeaderKeys {
		if baseParsed.Headers[k] != probeParsed.Headers[k] {
			changedHeaders = append(changedHeaders, k)
		}
	}
	sort.Strings(changedHeaders)

	timingDelta := probeElapsed - baseElapsed
	absDelta := timingDelta
	if absDelta < 0 {
		absDelta = -absDelta
	}

	verdict := "idempotent"
	summary := "Responses are identical in status, body hash, and within timing threshold (volatile headers ignored)."
	switch {
	case baseParsed.StatusCode != probeParsed.StatusCode:
		verdict = "differential:status"
		summary = fmt.Sprintf("HTTP status changed from %d to %d.", baseParsed.StatusCode, probeParsed.StatusCode)
	case bodyHashBase != bodyHashProbe:
		verdict = "differential:content"
		summary = fmt.Sprintf("Response body differs (status %d unchanged; %d B vs %d B).", baseParsed.StatusCode, len(baseParsed.Body), len(probeParsed.Body))
	case (baseElapsed > 0 || probeElapsed > 0) && absDelta >= threshold:
		verdict = "differential:timing"
		summary = fmt.Sprintf("Significant timing differential detected: %d ms delta (threshold %d ms).", timingDelta, threshold)
	}

	out := compareResponse{
		Verdict:          verdict,
		BaselinePath:     cleanBase,
		ProbePath:        cleanProbe,
		StatusBaseline:   baseParsed.StatusCode,
		StatusProbe:      probeParsed.StatusCode,
		BodyHashBaseline: bodyHashBase,
		BodyHashProbe:    bodyHashProbe,
		TimingDeltaMs:    timingDelta,
		ChangedHeaders:   changedHeaders,
		Summary:          summary,
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString("# ⚖️ Differential Comparison\n\n")
		sb.WriteString(fmt.Sprintf("- **Verdict**: `%s`\n", out.Verdict))
		sb.WriteString(fmt.Sprintf("- **Baseline**: `%s` (Status `%d`, Body SHA-256 `%.12s...`)\n", out.BaselinePath, out.StatusBaseline, out.BodyHashBaseline))
		sb.WriteString(fmt.Sprintf("- **Probe**: `%s` (Status `%d`, Body SHA-256 `%.12s...`)\n", out.ProbePath, out.StatusProbe, out.BodyHashProbe))
		sb.WriteString(fmt.Sprintf("- **Timing Delta**: `%d ms`\n", out.TimingDeltaMs))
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

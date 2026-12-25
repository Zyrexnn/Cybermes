package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"cybermes/pkg/inject"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerInjectionTools() {
	tool := mcp.NewTool(
		"cybermes_injection_probe",
		mcp.WithDescription("Deterministic injection oracle for one parameter: 'ssti' (paired arithmetic differentials per template syntax), 'xxe' (external-entity parser error with a random file), or 'crlf' (response-header injection with a nonce marker). Reflection of the payload is treated as NOT confirmed; evidence is saved to recon/<slug>/injection_<kind>.json for cybermes_verify_evidence."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope resolution and artifact storage.")),
		mcp.WithString("url", mcp.Required(), mcp.Description("In-scope URL carrying the parameter (its own query string is preserved).")),
		mcp.WithString("param", mcp.Required(), mcp.Description("Parameter name to inject into.")),
		mcp.WithString("kind", mcp.Description("Oracle: 'ssti', 'xxe', or 'crlf'."), mcp.Enum("ssti", "xxe", "crlf"), mcp.DefaultString("ssti")),
		mcp.WithString("method", mcp.Description("Placement: 'GET' (query string) or 'POST' (form body)."), mcp.Enum("GET", "POST"), mcp.DefaultString("GET")),
		mcp.WithNumber("timeout_seconds", mcp.Description("Execution timeout in seconds (default: 60)."), mcp.DefaultNumber(60)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)
	s.mcpServer.AddTool(tool, s.handleInjectionProbe)
}

type injectionReport struct {
	Kind      string           `json:"kind"`
	URL       string           `json:"url"`
	Param     string           `json:"param"`
	Method    string           `json:"method"`
	Tested    int              `json:"tested"`
	Confirmed bool             `json:"confirmed"`
	Findings  []inject.Finding `json:"findings"`
}

func (s *Server) handleInjectionProbe(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	rawURL := strings.TrimSpace(request.GetString("url", ""))
	if rawURL == "" {
		return mcp.NewToolResultError("url parameter is required"), nil
	}
	param := strings.TrimSpace(request.GetString("param", ""))
	if param == "" {
		return mcp.NewToolResultError("param parameter is required"), nil
	}
	kind := inject.Kind(strings.ToLower(strings.TrimSpace(request.GetString("kind", "ssti"))))
	method := strings.ToUpper(strings.TrimSpace(request.GetString("method", "GET")))
	if method != http.MethodPost {
		method = http.MethodGet
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))
	timeout := time.Duration(normalizeRateLimit(request.GetInt("timeout_seconds", 60), 60, 120)) * time.Second

	if _, err := url.Parse(rawURL); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid url %q", rawURL)), nil
	}

	steps, err := inject.StepsFor(kind, nonceHex())
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	cfg, scopeErr := s.loadAndEnforceRequestScope(rawURL, targetSlug, method, "vulnerability_testing")
	if scopeErr != nil {
		return scopeErr, nil
	}
	defRate, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'; active HTTP requests are disabled"), nil
	}
	guard := s.newHTTPGuard(cfg, targetSlug, "vulnerability_testing", defRate, false)
	client := guard.Client(timeout)

	baselineRaw, err := s.sendInjectionProbe(ctx, client, rawURL, param, "cybermes_probe_1", kind, method)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("baseline request failed: %v", err)), nil
	}
	baseline := toInjectResponse(baselineRaw)

	responses := make([]inject.Response, 0, len(steps))
	for _, step := range steps {
		if ctx.Err() != nil {
			break
		}
		probeRaw, pErr := s.sendInjectionProbe(ctx, client, rawURL, param, step.Payload, kind, method)
		if pErr != nil {
			responses = append(responses, inject.Response{})
			continue
		}
		responses = append(responses, toInjectResponse(probeRaw))
	}

	verdict := inject.Evaluate(kind, steps, baseline, responses)
	report := &injectionReport{
		Kind:      string(kind),
		URL:       rawURL,
		Param:     param,
		Method:    method,
		Tested:    verdict.Tested,
		Confirmed: verdict.Confirmed,
		Findings:  verdict.Findings,
	}
	savedPath := s.saveReconJSON(targetSlug, "injection_"+string(kind)+".json", "cybermes_injection_probe", rawURL, 0, report)
	return s.renderInjection(format, report, savedPath)
}

// sendInjectionProbe places payload at the injection point and returns the response.
//
// The payload is written byte-exact: url.Values.Encode would turn %0d%0a into
// %250d%250a and destroy CRLF payloads, so the query string and form body are built
// by hand instead. XXE payloads are sent as the raw XML request body.
func (s *Server) sendInjectionProbe(ctx context.Context, client *http.Client, rawURL, param, payload string, kind inject.Kind, method string) (*http.Response, error) {
	var req *http.Request
	var err error

	switch {
	case kind == inject.KindXXE:
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/xml")
		}
	case method == http.MethodPost:
		body := param + "=" + payload
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	default:
		u, pErr := url.Parse(rawURL)
		if pErr != nil {
			return nil, pErr
		}
		u.Fragment = ""
		// RawQuery must NOT include the leading "?"; url.String() adds it.
		if u.RawQuery == "" {
			u.RawQuery = param + "=" + payload
		} else {
			u.RawQuery = u.RawQuery + "&" + param + "=" + payload
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Cybermes-InjectionProbe/3.5 (Authorized Security Assessment)")
	return client.Do(req)
}

func toInjectResponse(resp *http.Response) inject.Response {
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return inject.Response{StatusCode: resp.StatusCode, Header: resp.Header, Body: string(body)}
}

// nonceHex returns a short random hex marker for this probe run.
func nonceHex() string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%012x", time.Now().UnixNano()&0xffffffffffff)
	}
	return hex.EncodeToString(buf)
}

func (s *Server) renderInjection(format string, report *injectionReport, savedPath string) (*mcp.CallToolResult, error) {
	payload := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"kind":                     report.Kind,
		"url":                      report.URL,
		"param":                    report.Param,
		"method":                   report.Method,
		"tested":                   report.Tested,
		"confirmed":                report.Confirmed,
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
	sb.WriteString(fmt.Sprintf("# 🧪 Injection Probe (%s): `%s`\n\n", report.Kind, report.URL))
	sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
	sb.WriteString(fmt.Sprintf("- **Parameter**: `%s` (%s)\n", report.Param, report.Method))
	sb.WriteString(fmt.Sprintf("- **Tested**: `%d` | **Confirmed**: `%v`\n", report.Tested, report.Confirmed))
	if savedPath != "" {
		sb.WriteString(fmt.Sprintf("- **Raw Artifact**: `%s`\n", savedPath))
	}
	for _, f := range report.Findings {
		sb.WriteString(fmt.Sprintf("\n- **%s** [%s] group `%s` — evidence `%s`\n", strings.ToUpper(report.Kind), f.Strength, f.Group, f.Evidence))
	}
	return mcp.NewToolResultText(sb.String()), nil
}

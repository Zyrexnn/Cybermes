package mcp

import (
	"archive/zip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"cybermes/pkg/provenance"
	"cybermes/pkg/verify"
	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerExtraTools() {
	raceTool := mcp.NewTool(
		"cybermes_race_test",
		mcp.WithDescription("Send N synchronized parallel scope-guarded HTTP requests to detect race conditions, TOCTOU, or single-use token/limit bypasses, saving a provenanced summary under recon/<target_slug>/."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(true),
		mcp.WithIdempotentHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("url", mcp.Required(), mcp.Description("Scope-guarded target URL.")),
		mcp.WithString("target_slug", mcp.Description("Target slug for scope and artifact storage.")),
		mcp.WithString("method", mcp.Description("HTTP method (default: POST)."), mcp.Enum("GET", "POST", "PUT", "PATCH", "DELETE"), mcp.DefaultString("POST")),
		mcp.WithString("body", mcp.Description("Optional request body payload.")),
		mcp.WithString("headers", mcp.Description("Optional custom HTTP headers.")),
		mcp.WithString("cookies", mcp.Description("Optional Cookie header.")),
		mcp.WithString("auth_profile", mcp.Description("Optional auth_profile from scope.yaml testing_accounts.")),
		mcp.WithNumber("concurrency", mcp.Description("Number of synchronized parallel requests (default: 5, max: 20)."), mcp.DefaultNumber(5)),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)

	jwtTool := mcp.NewTool(
		"cybermes_jwt_inspect",
		mcp.WithDescription("Offline JWT security inspector: decodes header & payload, flags alg:none, missing/expired exp, and optionally checks HS256/HS384/HS512 signatures against common weak secrets (zero network calls)."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString("token", mcp.Required(), mcp.Description("JWT token string (with or without 'Bearer ' prefix).")),
		mcp.WithBoolean("check_weak_secrets", mcp.Description("Check HMAC signatures against a small built-in weak-secret dictionary (default: true)."), mcp.DefaultBool(true)),
		mcp.WithArray("candidate_secrets", mcp.WithStringItems(), mcp.Description("Optional extra candidate secrets to verify locally against HMAC JWTs.")),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)

	idorTool := mcp.NewTool(
		"cybermes_idor_matrix",
		mcp.WithDescription("Run an automated cross-account access-control differential matrix across two scope.yaml testing_accounts profiles (profile_a vs profile_b), saving provenanced captures and running server-side CompareArtifacts."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString("target_slug", mcp.Required(), mcp.Description("Target slug for scope and artifact storage.")),
		mcp.WithArray("urls", mcp.Required(), mcp.WithStringItems(), mcp.Description("List of scope-guarded URLs to test across both auth profiles.")),
		mcp.WithString("profile_a", mcp.Required(), mcp.Description("Baseline role/username in scope.yaml testing_accounts (e.g. 'user_a').")),
		mcp.WithString("profile_b", mcp.Required(), mcp.Description("Comparison role/username in scope.yaml testing_accounts (e.g. 'user_b').")),
		mcp.WithString("method", mcp.Description("HTTP method (default: GET)."), mcp.Enum("GET", "POST", "PUT", "PATCH"), mcp.DefaultString("GET")),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)

	exportTool := mcp.NewTool(
		"cybermes_verify_export",
		mcp.WithDescription("Create or verify a tamper-evident offline evidence ZIP bundle (reports/<slug>/export_<slug>.zip) containing findings, summaries, provenanced recon artifacts, and a SHA-256 MANIFEST.sha256.json (stdlib-only)."),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString("action", mcp.Required(), mcp.Description("Operation: 'export' (create bundle) or 'verify' (validate bundle SHA-256 manifest)."), mcp.Enum("export", "verify")),
		mcp.WithString("target_slug", mcp.Description("Target slug in reports/ (required for action='export').")),
		mcp.WithString("export_path", mcp.Description("Workspace-relative path to ZIP bundle under reports/ (required for action='verify').")),
		mcp.WithString("format", mcp.Description("Output format: 'json' (default) or 'markdown'."), mcp.Enum("json", "markdown"), mcp.DefaultString("json")),
	)

	s.mcpServer.AddTool(raceTool, s.handleRaceTest)
	s.mcpServer.AddTool(jwtTool, s.handleJWTInspect)
	s.mcpServer.AddTool(idorTool, s.handleIDORMatrix)
	s.mcpServer.AddTool(exportTool, s.handleVerifyExport)
}

func (s *Server) handleRaceTest(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rawURL := strings.TrimSpace(request.GetString("url", ""))
	if rawURL == "" {
		return mcp.NewToolResultError("url parameter is required"), nil
	}
	targetSlug := s.resolveSlug(request.GetString("target_slug", ""), rawURL)
	method := strings.ToUpper(strings.TrimSpace(request.GetString("method", "POST")))
	body := request.GetString("body", "")
	headersRaw := request.GetString("headers", "")
	cookies := strings.TrimSpace(request.GetString("cookies", ""))
	authProfile := strings.TrimSpace(request.GetString("auth_profile", ""))
	n := request.GetInt("concurrency", 5)
	if n < 2 {
		n = 2
	}
	if n > 20 {
		n = 20
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	cfg, scopeErr := s.loadAndEnforceRequestScope(rawURL, targetSlug, method, "vulnerability_testing")
	if scopeErr != nil {
		return scopeErr, nil
	}
	_, maxRate := cfg.EffectiveRateLimits()
	if maxRate == 0 {
		return mcp.NewToolResultError("Scope Guard Violation: noise_profile is set to 'off'"), nil
	}

	headers := parseCustomHeaders(headersRaw)
	var authHeaderVal, authTokenEnv string
	if authProfile != "" {
		hName, hVal, envKey, aErr := resolveAuthProfile(cfg, authProfile)
		if aErr != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Auth Profile Error: %v", aErr)), nil
		}
		authHeaderVal = hVal
		authTokenEnv = envKey
		if headers == nil {
			headers = make(map[string]string)
		}
		headers[hName] = hVal
	}

	// Rate=0 for synchronized burst, but scope + DNS pin + persistent budget are strictly enforced!
	guard := s.newHTTPGuard(cfg, targetSlug, "vulnerability_testing", 0, false)
	client := guard.Client(15 * time.Second)

	type slotResult struct {
		Index      int    `json:"index"`
		StatusCode int    `json:"status_code"`
		BodySHA256 string `json:"body_sha256,omitempty"`
		ElapsedMs  int64  `json:"elapsed_ms"`
		Error      string `json:"error,omitempty"`
	}

	results := make([]slotResult, n)
	gate := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-gate
			var bodyReader io.Reader
			if body != "" {
				bodyReader = strings.NewReader(body)
			}
			req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
			if err != nil {
				results[idx] = slotResult{Index: idx, Error: err.Error()}
				return
			}
			req.Header.Set("User-Agent", "Cybermes-RaceTest/3.5")
			if cookies != "" {
				req.Header.Set("Cookie", cookies)
			}
			for k, v := range headers {
				if strings.TrimSpace(k) != "" {
					req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
				}
			}
			start := time.Now()
			resp, err := client.Do(req)
			dur := time.Since(start).Milliseconds()
			if err != nil {
				results[idx] = slotResult{Index: idx, ElapsedMs: dur, Error: redactAuthSecret(err.Error(), authHeaderVal, authTokenEnv)}
				return
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
			_ = resp.Body.Close()
			sum := sha256.Sum256(b)
			results[idx] = slotResult{
				Index:      idx,
				StatusCode: resp.StatusCode,
				BodySHA256: hex.EncodeToString(sum[:]),
				ElapsedMs:  dur,
			}
		}(i)
	}

	close(gate)
	wg.Wait()

	statusCounts := map[int]int{}
	uniqueBodies := map[string]bool{}
	success2xx := 0
	for _, r := range results {
		if r.StatusCode > 0 {
			statusCounts[r.StatusCode]++
			if r.StatusCode >= 200 && r.StatusCode < 300 {
				success2xx++
			}
		}
		if r.BodySHA256 != "" {
			uniqueBodies[r.BodySHA256] = true
		}
	}

	out := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"url":                      rawURL,
		"method":                   method,
		"concurrency":              n,
		"status_distribution":      statusCounts,
		"unique_body_hashes":       len(uniqueBodies),
		"success_2xx_count":        success2xx,
		"potential_race":           success2xx > 1 || len(uniqueBodies) > 1,
		"results":                  results,
	}

	savedRel := filepath.ToSlash(filepath.Join("recon", targetSlug, uniqueRawFilename("race", "json")))
	savedAbs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(savedRel))
	if isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), savedAbs) {
		if err := os.MkdirAll(filepath.Dir(savedAbs), 0755); err == nil {
			if encoded, err := json.MarshalIndent(out, "", "  "); err == nil {
				if err := os.WriteFile(savedAbs, encoded, 0600); err == nil {
					_ = os.Chmod(savedAbs, 0600)
					out["saved_path"] = savedRel
					_ = provenance.WriteManifest(s.cfg.RootDir, savedRel, provenance.Manifest{
						Tool:       "cybermes_race_test",
						TargetSlug: targetSlug,
						TargetURL:  rawURL,
					})
				}
			}
		}
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# 🏁 Race Condition Test: `%s %s`\n\n", method, rawURL))
		sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
		sb.WriteString(fmt.Sprintf("- **Concurrency**: `%d` | **2xx Count**: `%d` | **Unique Bodies**: `%d`\n", n, success2xx, len(uniqueBodies)))
		sb.WriteString(fmt.Sprintf("- **Potential Race Anomaly**: `%v`\n", success2xx > 1 || len(uniqueBodies) > 1))
		return mcp.NewToolResultText(sb.String()), nil
	}
	data, _ := json.MarshalIndent(out, "", "  ")
	return mcp.NewToolResultText(string(data)), nil
}

var defaultWeakJWTSecrets = []string{
	"secret", "password", "123456", "jwt_secret", "changeme",
	"supersecret", "test", "admin", "mysecretkey", "default",
}

func (s *Server) handleJWTInspect(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rawToken := strings.TrimSpace(request.GetString("token", ""))
	rawToken = strings.TrimSpace(strings.TrimPrefix(rawToken, "Bearer "))
	rawToken = strings.TrimSpace(strings.TrimPrefix(rawToken, "bearer "))
	if rawToken == "" {
		return mcp.NewToolResultError("token parameter is required"), nil
	}
	checkWeak := request.GetBool("check_weak_secrets", true)
	extraSecrets := extractStringListArg(request, "candidate_secrets")
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return mcp.NewToolResultError(fmt.Sprintf("invalid JWT structure: expected 3 dot-separated segments, got %d", len(parts))), nil
	}

	headBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid JWT header base64url: %v", err)), nil
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid JWT payload base64url: %v", err)), nil
	}

	var header map[string]any
	var payload map[string]any
	if err := json.Unmarshal(headBytes, &header); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid JWT header JSON: %v", err)), nil
	}
	if err := json.Unmarshal(payBytes, &payload); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("invalid JWT payload JSON: %v", err)), nil
	}

	var issues []string
	alg, _ := header["alg"].(string)
	if alg == "" || strings.EqualFold(alg, "none") {
		issues = append(issues, "insecure_alg_none: JWT header uses alg=none or omits alg")
	}
	if _, hasKid := header["kid"]; hasKid {
		issues = append(issues, "kid_header_present: test kid parameter for path traversal or SQLi")
	}
	if _, hasJku := header["jku"]; hasJku {
		issues = append(issues, "jku_header_present: test jku URL for SSRF/key spoofing")
	}

	now := time.Now().Unix()
	expired := false
	if expRaw, ok := payload["exp"]; ok {
		if expF, ok := expRaw.(float64); ok && int64(expF) < now {
			expired = true
			issues = append(issues, "token_expired: exp claim is in the past")
		}
	} else {
		issues = append(issues, "missing_exp_claim: token does not specify expiration")
	}

	weakSecretMatched := ""
	if checkWeak || len(extraSecrets) > 0 {
		var hashFn func() hash.Hash
		switch strings.ToUpper(alg) {
		case "HS256":
			hashFn = sha256.New
		case "HS384":
			hashFn = sha512.New384
		case "HS512":
			hashFn = sha512.New
		}
		if hashFn != nil {
			sigBytes, sErr := base64.RawURLEncoding.DecodeString(parts[2])
			if sErr == nil {
				signingInput := []byte(parts[0] + "." + parts[1])
				candidates := make([]string, 0, len(defaultWeakJWTSecrets)+len(extraSecrets))
				if checkWeak {
					candidates = append(candidates, defaultWeakJWTSecrets...)
				}
				candidates = append(candidates, extraSecrets...)
				for _, cand := range candidates {
					mac := hmac.New(hashFn, []byte(cand))
					_, _ = mac.Write(signingInput)
					if hmac.Equal(sigBytes, mac.Sum(nil)) {
						weakSecretMatched = cand
						issues = append(issues, fmt.Sprintf("weak_hmac_secret: signature verified with weak secret %q", cand))
						break
					}
				}
			}
		}
	}

	out := map[string]any{
		"alg":                 alg,
		"header":              header,
		"payload":             payload,
		"expired":             expired,
		"weak_secret_matched": weakSecretMatched != "",
		"weak_secret":         weakSecretMatched,
		"issues":              issues,
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString("# 🔐 JWT Security Inspection\n\n")
		sb.WriteString(fmt.Sprintf("- **Algorithm**: `%s` | **Expired**: `%v` | **Weak Secret Found**: `%v`\n", alg, expired, weakSecretMatched != ""))
		for _, iss := range issues {
			sb.WriteString(fmt.Sprintf("- ⚠️ %s\n", iss))
		}
		return mcp.NewToolResultText(sb.String()), nil
	}
	data, _ := json.MarshalIndent(out, "", "  ")
	return mcp.NewToolResultText(string(data)), nil
}

func (s *Server) handleIDORMatrix(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
	if targetSlug == "" {
		return mcp.NewToolResultError("target_slug is required"), nil
	}
	urls := extractStringListArg(request, "urls")
	if len(urls) == 0 {
		return mcp.NewToolResultError("urls array is required"), nil
	}
	profileA := strings.TrimSpace(request.GetString("profile_a", ""))
	profileB := strings.TrimSpace(request.GetString("profile_b", ""))
	if profileA == "" || profileB == "" {
		return mcp.NewToolResultError("profile_a and profile_b are required"), nil
	}
	method := strings.ToUpper(strings.TrimSpace(request.GetString("method", "GET")))
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	type matrixRow struct {
		URL           string `json:"url"`
		StatusA       int    `json:"status_a"`
		StatusB       int    `json:"status_b"`
		ArtifactA     string `json:"artifact_a"`
		ArtifactB     string `json:"artifact_b"`
		Verdict       string `json:"verdict"`
		PotentialIDOR bool   `json:"potential_idor"`
		Error         string `json:"error,omitempty"`
	}

	captureAs := func(u, profile string) (int, string, error) {
		cfg, scopeErr := s.loadAndEnforceRequestScope(u, targetSlug, method, "vulnerability_testing")
		if scopeErr != nil {
			txt, _ := mcp.AsTextContent(scopeErr.Content[0])
			return 0, "", fmt.Errorf("%s", txt.Text)
		}
		defRate, maxRate := cfg.EffectiveRateLimits()
		if maxRate == 0 {
			return 0, "", fmt.Errorf("noise_profile is off")
		}
		hName, hVal, envKey, aErr := resolveAuthProfile(cfg, profile)
		if aErr != nil {
			return 0, "", aErr
		}
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("User-Agent", "Cybermes-IDORMatrix/3.5")
		req.Header.Set(hName, hVal)

		guard := s.newHTTPGuard(cfg, targetSlug, "vulnerability_testing", defRate, false)
		start := time.Now()
		resp, err := guard.Client(15 * time.Second).Do(req)
		elapsed := time.Since(start).Milliseconds()
		if err != nil {
			return 0, "", fmt.Errorf("%s", redactAuthSecret(err.Error(), hVal, envKey))
		}
		defer resp.Body.Close()
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))

		rel := filepath.ToSlash(filepath.Join("recon", targetSlug, uniqueRawFilename("idor_"+sanitizeSlug(profile), "txt")))
		abs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
			return resp.StatusCode, "", err
		}
		var rawBuf strings.Builder
		rawBuf.WriteString(fmt.Sprintf("%s %s HTTP/1.1\nHost: %s\n%s: [REDACTED:%s]\n",
			req.Method, req.URL.RequestURI(), req.URL.Host, hName, envKey))
		reqPart := rawBuf.String()
		rawBuf.WriteString("\n--- RESPONSE ---\n")
		respOffset := int64(rawBuf.Len())
		var respBuf strings.Builder
		respBuf.WriteString(fmt.Sprintf("%s %d %s\n", resp.Proto, resp.StatusCode, http.StatusText(resp.StatusCode)))
		respKeys := make([]string, 0, len(resp.Header))
		for k := range resp.Header {
			respKeys = append(respKeys, k)
		}
		sort.Strings(respKeys)
		for _, k := range respKeys {
			respBuf.WriteString(fmt.Sprintf("%s: %s\n", k, strings.Join(resp.Header[k], ", ")))
		}
		respBuf.WriteString("\n")
		respBuf.Write(bodyBytes)
		respPart := respBuf.String()
		rawBuf.WriteString(respPart)
		if err := os.WriteFile(abs, []byte(rawBuf.String()), 0600); err != nil {
			return resp.StatusCode, "", err
		}
		_ = os.Chmod(abs, 0600)
		_ = provenance.WriteManifest(s.cfg.RootDir, rel, provenance.Manifest{
			Tool:           "cybermes_idor_matrix",
			TargetSlug:     targetSlug,
			TargetURL:      u,
			RequestSHA256:  provenance.HashBytes([]byte(reqPart)),
			ResponseSHA256: provenance.HashBytes([]byte(respPart)),
			ResponseOffset: respOffset,
			ElapsedMs:      elapsed,
		})
		return resp.StatusCode, rel, nil
	}

	rows := make([]matrixRow, 0, len(urls))
	for _, u := range urls {
		stA, artA, errA := captureAs(u, profileA)
		if errA != nil {
			rows = append(rows, matrixRow{URL: u, Error: fmt.Sprintf("profile_a (%s): %v", profileA, errA)})
			continue
		}
		stB, artB, errB := captureAs(u, profileB)
		if errB != nil {
			rows = append(rows, matrixRow{URL: u, StatusA: stA, ArtifactA: artA, Error: fmt.Sprintf("profile_b (%s): %v", profileB, errB)})
			continue
		}
		cmp, cmpErr := verify.CompareArtifacts(s.cfg.RootDir, artA, artB, verify.CompareOptions{TargetSlug: targetSlug})
		verdict := "error"
		if cmpErr == nil {
			verdict = cmp.Verdict
		}
		// If profile_b gets 200 with identical response body to profile_a's resource, flag potential IDOR/BOLA
		potential := stA == http.StatusOK && stB == http.StatusOK && verdict == "idempotent"
		rows = append(rows, matrixRow{
			URL:           u,
			StatusA:       stA,
			StatusB:       stB,
			ArtifactA:     artA,
			ArtifactB:     artB,
			Verdict:       verdict,
			PotentialIDOR: potential,
		})
	}

	out := map[string]any{
		"untrusted_target_content": true,
		"content_security_note":    untrustedTargetContentNote,
		"target_slug":              targetSlug,
		"profile_a":                profileA,
		"profile_b":                profileB,
		"rows":                     rows,
	}
	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# 🪪 IDOR/BOLA Matrix (`%s` vs `%s`)\n\n", profileA, profileB))
		sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
		sb.WriteString("| URL | Status A | Status B | Compare Verdict | Potential IDOR |\n| :--- | :---: | :---: | :--- | :---: |\n")
		for _, r := range rows {
			sb.WriteString(fmt.Sprintf("| `%s` | `%d` | `%d` | `%s` | `%v` |\n", r.URL, r.StatusA, r.StatusB, r.Verdict, r.PotentialIDOR))
		}
		return mcp.NewToolResultText(sb.String()), nil
	}
	data, _ := json.MarshalIndent(out, "", "  ")
	return mcp.NewToolResultText(string(data)), nil
}

type exportManifest struct {
	Version    int               `json:"version"`
	TargetSlug string            `json:"target_slug"`
	CreatedAt  string            `json:"created_at"`
	Files      map[string]string `json:"files"`
}

func (s *Server) handleVerifyExport(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	action := strings.ToLower(strings.TrimSpace(request.GetString("action", "")))
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	if action == "export" {
		targetSlug := sanitizeSlug(request.GetString("target_slug", ""))
		if targetSlug == "" {
			return mcp.NewToolResultError("target_slug is required for action='export'"), nil
		}
		targetReportDir := filepath.Join(s.cfg.ReportsDir, targetSlug)
		if _, err := os.Stat(targetReportDir); err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("report directory for %q not found", targetSlug)), nil
		}

		exportRel := filepath.ToSlash(filepath.Join("reports", targetSlug, fmt.Sprintf("export_%s.zip", targetSlug)))
		exportAbs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(exportRel))
		if !isSafeSubpath(s.cfg.ReportsDir, exportAbs) {
			return mcp.NewToolResultError("Access Denied: unsafe export path"), nil
		}

		zipFile, err := os.OpenFile(exportAbs, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("failed to create export zip: %v", err)), nil
		}
		zw := zip.NewWriter(zipFile)

		manifest := exportManifest{
			Version:    1,
			TargetSlug: targetSlug,
			CreatedAt:  time.Now().UTC().Format(time.RFC3339),
			Files:      make(map[string]string),
		}

		const (
			maxExportFileBytes  int64 = 16 * 1024 * 1024
			maxExportTotalBytes int64 = 64 * 1024 * 1024
		)
		var totalExported int64
		addFile := func(arcName, absFile, allowedRoot string) error {
			// Reject symlinks & paths escaping allowedRoot (C-6)
			lfi, err := os.Lstat(absFile)
			if err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
				return nil
			}
			if !isSafeSubpath(allowedRoot, absFile) {
				return nil
			}
			if lfi.Size() > maxExportFileBytes || totalExported+lfi.Size() > maxExportTotalBytes {
				return nil
			}
			f, err := os.Open(absFile)
			if err != nil {
				return err
			}
			data, err := io.ReadAll(io.LimitReader(f, maxExportFileBytes+1))
			_ = f.Close()
			if err != nil || int64(len(data)) > maxExportFileBytes {
				return err
			}
			w, err := zw.Create(arcName)
			if err != nil {
				return err
			}
			if _, err := w.Write(data); err != nil {
				return err
			}
			totalExported += int64(len(data))
			sum := sha256.Sum256(data)
			manifest.Files[arcName] = hex.EncodeToString(sum[:])
			return nil
		}

		// Add reports/<slug> files (excluding the zip itself and symlinks)
		_ = filepath.WalkDir(targetReportDir, func(p string, d os.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 || p == exportAbs {
				return nil
			}
			rel, rErr := filepath.Rel(s.cfg.RootDir, p)
			if rErr != nil {
				return nil
			}
			return addFile(filepath.ToSlash(rel), p, targetReportDir)
		})

		// Add recon/<slug> files + provenance sidecars (excluding symlinks)
		targetReconDir := filepath.Join(s.cfg.RootDir, "recon", targetSlug)
		if _, err := os.Stat(targetReconDir); err == nil {
			_ = filepath.WalkDir(targetReconDir, func(p string, d os.DirEntry, wErr error) error {
				if wErr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
					return nil
				}
				rel, rErr := filepath.Rel(s.cfg.RootDir, p)
				if rErr != nil {
					return nil
				}
				return addFile(filepath.ToSlash(rel), p, targetReconDir)
			})
		}

		// Write MANIFEST.sha256.json
		mBytes, _ := json.MarshalIndent(manifest, "", "  ")
		mw, err := zw.Create("MANIFEST.sha256.json")
		if err != nil {
			_ = zw.Close()
			_ = zipFile.Close()
			return mcp.NewToolResultError(fmt.Sprintf("failed to write manifest to zip: %v", err)), nil
		}
		_, _ = mw.Write(mBytes)
		if err := zw.Close(); err != nil {
			_ = zipFile.Close()
			return mcp.NewToolResultError(fmt.Sprintf("failed to finalize zip: %v", err)), nil
		}
		_ = zipFile.Close()

		out := map[string]any{
			"action":      "export",
			"target_slug": targetSlug,
			"export_path": exportRel,
			"file_count":  len(manifest.Files),
		}
		if format == "markdown" {
			return mcp.NewToolResultText(fmt.Sprintf("# 📦 Evidence Export Created\n\n- **Bundle**: `%s`\n- **Files Hashed**: `%d`\n", exportRel, len(manifest.Files))), nil
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	if action == "verify" {
		exportPath := strings.TrimSpace(request.GetString("export_path", ""))
		if exportPath == "" {
			return mcp.NewToolResultError("export_path is required for action='verify'"), nil
		}
		_, absZip, cErr := resolveConfinedRelPath(s.cfg.RootDir, exportPath)
		if cErr != nil || !isSafeSubpath(s.cfg.ReportsDir, absZip) {
			return mcp.NewToolResultError(fmt.Sprintf("Access Denied: export_path %q must reside under reports/", exportPath)), nil
		}

		zr, err := zip.OpenReader(absZip)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("failed to open zip bundle: %v", err)), nil
		}
		defer zr.Close()

		const (
			maxVerifyEntries    = 2000
			maxVerifyEntryBytes = 32 * 1024 * 1024
			maxVerifyTotalBytes = 128 * 1024 * 1024
		)
		if len(zr.File) > maxVerifyEntries {
			return mcp.NewToolResultError(fmt.Sprintf("export verification rejected: archive has %d entries (max %d)", len(zr.File), maxVerifyEntries)), nil
		}

		var manifest *exportManifest
		actualHashes := make(map[string]string)
		var totalRead int64

		for _, f := range zr.File {
			// Reject Zip-Slip paths (.., leading /, backslashes) (C-6)
			if strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, `\`) {
				return mcp.NewToolResultError(fmt.Sprintf("export verification rejected: unsafe archive entry path %q", f.Name)), nil
			}
			rc, err := f.Open()
			if err != nil {
				return mcp.NewToolResultError(fmt.Sprintf("failed to read %s from zip: %v", f.Name, err)), nil
			}
			data, err := io.ReadAll(io.LimitReader(rc, maxVerifyEntryBytes+1))
			_ = rc.Close()
			if err != nil {
				return mcp.NewToolResultError(fmt.Sprintf("failed to read %s body: %v", f.Name, err)), nil
			}
			if int64(len(data)) > maxVerifyEntryBytes {
				return mcp.NewToolResultError(fmt.Sprintf("export verification rejected: entry %q exceeds 32 MB limit", f.Name)), nil
			}
			totalRead += int64(len(data))
			if totalRead > maxVerifyTotalBytes {
				return mcp.NewToolResultError("export verification rejected: total decompressed size exceeds 128 MB limit"), nil
			}
			if f.Name == "MANIFEST.sha256.json" {
				if manifest != nil {
					return mcp.NewToolResultError("export verification rejected: duplicate MANIFEST.sha256.json entry"), nil
				}
				var m exportManifest
				if err := json.Unmarshal(data, &m); err != nil {
					return mcp.NewToolResultError(fmt.Sprintf("invalid MANIFEST.sha256.json: %v", err)), nil
				}
				manifest = &m
				continue
			}
			if _, dup := actualHashes[f.Name]; dup {
				return mcp.NewToolResultError(fmt.Sprintf("export verification rejected: duplicate archive entry %q", f.Name)), nil
			}
			sum := sha256.Sum256(data)
			actualHashes[f.Name] = hex.EncodeToString(sum[:])
		}

		if manifest == nil {
			return mcp.NewToolResultError("export verification failed: MANIFEST.sha256.json missing from bundle"), nil
		}

		var mismatched, missing, unexpected []string
		for name, expectedSHA := range manifest.Files {
			actualSHA, exists := actualHashes[name]
			if !exists {
				missing = append(missing, name)
			} else if !strings.EqualFold(expectedSHA, actualSHA) {
				mismatched = append(mismatched, name)
			}
		}
		for name := range actualHashes {
			if _, ok := manifest.Files[name]; !ok {
				unexpected = append(unexpected, name)
			}
		}
		sort.Strings(mismatched)
		sort.Strings(missing)
		sort.Strings(unexpected)

		verified := len(mismatched) == 0 && len(missing) == 0 && len(unexpected) == 0
		out := map[string]any{
			"action":          "verify",
			"export_path":     exportPath,
			"target_slug":     manifest.TargetSlug,
			"verified":        verified,
			"files_checked":   len(manifest.Files),
			"mismatched":      mismatched,
			"missing":         missing,
			"unexpected":      unexpected,
		}
		if format == "markdown" {
			return mcp.NewToolResultText(fmt.Sprintf("# ✅ Offline Export Verification\n\n- **Verified**: `%v`\n- **Files Checked**: `%d`\n- **Mismatched**: `%d` | **Missing**: `%d` | **Unexpected**: `%d`\n",
				verified, len(manifest.Files), len(mismatched), len(missing), len(unexpected))), nil
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	return mcp.NewToolResultError("action must be 'export' or 'verify'"), nil
}

package mcp

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"cybermes/pkg/provenance"
	"github.com/mark3labs/mcp-go/mcp"
)

func setupTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	rootDir := FindProjectRoot("")
	if rootDir == "" {
		t.Fatal("Could not locate project root directory")
	}

	cfg := Config{
		RootDir: rootDir,
		Version: "2.1.0-test",
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("Failed to create MCP server: %v", err)
	}

	return srv, rootDir
}

func TestNewServer(t *testing.T) {
	srv, _ := setupTestServer(t)

	if srv.MCPServer() == nil {
		t.Fatal("MCPServer instance should not be nil")
	}

	tools := srv.MCPServer().ListTools()
	expectedTools := []string{
		"cybermes_search_knowledge",
		"cybermes_list_skills",
		"cybermes_get_skill",
		"cybermes_get_doc",
		"cybermes_scan_secrets",
		"cybermes_aggregate_report",
		"cybermes_generate_pdf",
		"cybermes_list_findings",
		"cybermes_record_finding",
		"cybermes_record_coverage",
		"cybermes_coverage_frontier",
		"cybermes_retest_finding",
		"cybermes_validate_scope",
		"cybermes_http_probe",
		"cybermes_recon_crawl",
		"cybermes_subdomain_discovery",
		"cybermes_fuzz_endpoints",
		"cybermes_filter_stream",
		"cybermes_nuclei_scan",
		"cybermes_nmap_scan",
		"cybermes_check_environment",
		"cybermes_record_evidence",
		"cybermes_read_artifact",
		"cybermes_http_request",
		"cybermes_verify_evidence",
		"cybermes_compare",
		"cybermes_export_curl",
		"cybermes_oob_helper",
		"cybermes_ingest_api",
		"cybermes_passive_urls",
		"cybermes_race_test",
		"cybermes_jwt_inspect",
		"cybermes_idor_matrix",
		"cybermes_verify_export",
		"cybermes_param_discover",
		"cybermes_takeover_scan",
		"cybermes_js_mine",
		"cybermes_injection_probe",
		"cybermes_cors_test",
		"cybermes_open_redirect",
		"cybermes_graphql_audit",
		"cybermes_cookie_audit",
		"cybermes_email_security",
	}

	if len(tools) != len(expectedTools) {
		var actual []string
		for k := range tools {
			actual = append(actual, k)
		}
		t.Errorf("F-18 contract: expected %d tools, got %d (%v)", len(expectedTools), len(tools), actual)
	}

	for _, toolName := range expectedTools {
		st, ok := tools[toolName]
		if !ok {
			t.Errorf("Expected tool %s to be registered", toolName)
			continue
		}
		ann := st.Tool.Annotations
		if ann.ReadOnlyHint == nil || ann.DestructiveHint == nil || ann.IdempotentHint == nil || ann.OpenWorldHint == nil {
			t.Errorf("Tool %s is missing required MCP 2025-06-18 annotations: %+v", toolName, ann)
		}
	}

	prompts := srv.MCPServer().ListPrompts()
	expectedPrompts := []string{
		"cybermes_hunt",
		"cybermes_triage",
		"cybermes_api_audit",
		"cybermes_idor_matrix",
		"cybermes_403_bypass",
		"cybermes_ai_prompt_injection_audit",
	}
	for _, p := range expectedPrompts {
		if _, ok := prompts[p]; !ok {
			t.Errorf("Expected prompt %s to be registered", p)
		}
	}
}

func TestToolSearchKnowledge(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_search_knowledge",
			Arguments: map[string]any{
				"query":  "jwt bypass",
				"source": "all",
				"limit":  float64(2),
				"format": "markdown",
			},
		},
	}

	res, err := srv.handleSearchKnowledge(ctx, req)
	if err != nil {
		t.Fatalf("handleSearchKnowledge returned unexpected error: %v", err)
	}
	if res == nil || len(res.Content) == 0 {
		t.Fatal("handleSearchKnowledge returned empty result")
	}

	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}

	if !strings.Contains(text.Text, "Cybermes Knowledge Base") {
		t.Errorf("Expected output to mention Cybermes Knowledge Base, got: %s", text.Text)
	}
}

func TestToolSkills(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	// 1. List skills
	listReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_list_skills",
			Arguments: map[string]any{
				"filter": "idor",
				"limit":  float64(10),
			},
		},
	}

	listRes, err := srv.handleListSkills(ctx, listReq)
	if err != nil {
		t.Fatalf("handleListSkills error: %v", err)
	}

	listText, ok := mcp.AsTextContent(listRes.Content[0])
	if !ok || !strings.Contains(listText.Text, "hunt-idor") {
		t.Errorf("Expected skill listing to contain 'hunt-idor', got: %s", listText.Text)
	}

	// 2. Get specific skill
	getReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_get_skill",
			Arguments: map[string]any{
				"skill_name": "hunt-idor",
			},
		},
	}

	getRes, err := srv.handleGetSkill(ctx, getReq)
	if err != nil {
		t.Fatalf("handleGetSkill error: %v", err)
	}
	getText, ok := mcp.AsTextContent(getRes.Content[0])
	if !ok || !strings.Contains(getText.Text, "hunt-idor") {
		t.Errorf("Expected skill content to contain 'hunt-idor', got: %s", getText.Text)
	}
}

func TestToolScanSecrets(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	mockSnippet := `
		// Database config
		const awsKey = "AKIAIOSFODNN7EXAMPLE";
		const ghToken = "ghp_111122223333444455556666777788889999";
	`

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_scan_secrets",
			Arguments: map[string]any{
				"content":      mockSnippet,
				"mask_secrets": true,
				"format":       "json",
			},
		},
	}

	res, err := srv.handleScanSecrets(ctx, req)
	if err != nil {
		t.Fatalf("handleScanSecrets error: %v", err)
	}

	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok || !strings.Contains(text.Text, "AWS_ACCESS_KEY") || !strings.Contains(text.Text, "GH_PAT_CLASSIC") {
		t.Errorf("Expected secret scan output to contain AWS_ACCESS_KEY and GH_PAT_CLASSIC, got: %s", text.Text)
	}
}

func TestToolReportAndRecord(t *testing.T) {
	srv, rootDir := setupTestServer(t)
	ctx := context.Background()

	testSlug := "test_mcp_validation"
	targetDir := filepath.Join(rootDir, "reports", testSlug)
	reconDir := filepath.Join(rootDir, "recon", testSlug)
	defer os.RemoveAll(targetDir)
	defer os.RemoveAll(reconDir)

	artRel := filepath.ToSlash(filepath.Join("recon", testSlug, "http_idor.txt"))
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reconDir, "http_idor.txt"), []byte("GET /api/v1/invoices/99 HTTP/1.1\nHost: target\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"invoice_id\":99,\"owner\":\"other_user@example.com\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := provenance.WriteManifest(rootDir, artRel, provenance.Manifest{
		Tool:       "cybermes_http_request",
		TargetSlug: testSlug,
		TargetURL:  "https://target/api/v1/invoices/99",
		ElapsedMs:  20,
	}); err != nil {
		t.Fatal(err)
	}

	// Record a test finding
	recordReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_finding",
			Arguments: map[string]any{
				"target_slug":        testSlug,
				"severity":           "high",
				"title":              "Test IDOR Invoices",
				"endpoint":           "GET /api/v1/invoices/99",
				"description":        "Unit test description for IDOR vulnerability.",
				"reproduction_steps": "1. Send request with user B cookie\n2. Observe 200 OK",
				"artifact_path":      artRel,
				"evidence_quotes":    []any{`"owner":"other_user@example.com"`},
				"poc_script":         "import requests\nprint('poc')",
				"remediation":        "Validate object ownership.",
			},
		},
	}

	recRes, err := srv.handleRecordFinding(ctx, recordReq)
	if err != nil {
		t.Fatalf("handleRecordFinding error: %v", err)
	}
	recText, _ := mcp.AsTextContent(recRes.Content[0])
	if !strings.Contains(recText.Text, "high_test_idor_invoices.md") {
		t.Errorf("Expected recorded finding filename, got: %s", recText.Text)
	}

	// Verify Aggregate Report
	aggReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_aggregate_report",
			Arguments: map[string]any{
				"target_slug":  testSlug,
				"format":       "markdown",
				"generate_pdf": false,
			},
		},
	}

	aggRes, err := srv.handleAggregateReport(ctx, aggReq)
	if err != nil {
		t.Fatalf("handleAggregateReport error: %v", err)
	}
	aggText, _ := mcp.AsTextContent(aggRes.Content[0])
	if !strings.Contains(aggText.Text, testSlug) {
		t.Errorf("Expected aggregate report to contain target slug, got: %s", aggText.Text)
	}

	// Verify Generate PDF tool
	pdfReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_generate_pdf",
			Arguments: map[string]any{
				"target_slug": testSlug,
				"format":      "markdown",
			},
		},
	}
	pdfRes, err := srv.handleGeneratePDF(ctx, pdfReq)
	if err != nil {
		t.Fatalf("handleGeneratePDF error: %v", err)
	}
	pdfText, _ := mcp.AsTextContent(pdfRes.Content[0])
	if !strings.Contains(pdfText.Text, testSlug) {
		t.Errorf("Expected PDF generation output to contain target slug, got: %s", pdfText.Text)
	}
}

func TestResourceAndPrompts(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	// 1. Read skill resource template & static index
	resReq := mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{
			URI: "skills://hunt-idor",
		},
	}
	resContents, err := srv.handleReadSkillResource(ctx, resReq)
	if err != nil || len(resContents) == 0 {
		t.Fatalf("handleReadSkillResource error: %v", err)
	}

	skillsIndexReq := mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{
			URI: "skills://index",
		},
	}
	idxContents, err := srv.handleReadSkillsIndexResource(ctx, skillsIndexReq)
	if err != nil || len(idxContents) == 0 {
		t.Fatalf("handleReadSkillsIndexResource error: %v", err)
	}

	reportsIndexReq := mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{
			URI: "reports://index",
		},
	}
	repContents, err := srv.handleReadReportsIndexResource(ctx, reportsIndexReq)
	if err != nil || len(repContents) == 0 {
		t.Fatalf("handleReadReportsIndexResource error: %v", err)
	}

	knowledgeResReq := mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{
			URI: "knowledge://cheatsheets",
		},
	}
	knowContents, err := srv.handleReadKnowledgeCheatsheetsResource(ctx, knowledgeResReq)
	if err != nil || len(knowContents) == 0 {
		t.Fatalf("handleReadKnowledgeCheatsheetsResource error: %v", err)
	}

	// 2. Hunt prompt
	huntReq := mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{
			Name: "cybermes_hunt",
			Arguments: map[string]string{
				"target":     "api.target.com",
				"focus_area": "idor",
			},
		},
	}
	huntRes, err := srv.handleHuntPrompt(ctx, huntReq)
	if err != nil || len(huntRes.Messages) == 0 {
		t.Fatalf("handleHuntPrompt error: %v", err)
	}

	// 3. API Audit prompt
	apiAuditReq := mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{
			Name: "cybermes_api_audit",
			Arguments: map[string]string{
				"target_url": "https://api.target.com/v1",
				"api_type":   "rest",
			},
		},
	}
	apiRes, err := srv.handleApiAuditPrompt(ctx, apiAuditReq)
	if err != nil || len(apiRes.Messages) == 0 {
		t.Fatalf("handleApiAuditPrompt error: %v", err)
	}

	// 4. IDOR Matrix prompt
	idorReq := mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{
			Name: "cybermes_idor_matrix",
			Arguments: map[string]string{
				"target_url": "https://api.target.com",
				"endpoint":   "GET /invoices/{id}",
			},
		},
	}
	idorRes, err := srv.handleIdorMatrixPrompt(ctx, idorReq)
	if err != nil || len(idorRes.Messages) == 0 {
		t.Fatalf("handleIdorMatrixPrompt error: %v", err)
	}

	// 5. 403 Bypass prompt
	bypassReq := mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{
			Name: "cybermes_403_bypass",
			Arguments: map[string]string{
				"target_url":   "https://api.target.com",
				"blocked_path": "/admin/config",
			},
		},
	}
	bypassRes, err := srv.handleBypassPrompt(ctx, bypassReq)
	if err != nil || len(bypassRes.Messages) == 0 {
		t.Fatalf("handleBypassPrompt error: %v", err)
	}

	// 6. AI Prompt Injection Audit prompt
	aiAuditReq := mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{
			Name: "cybermes_ai_prompt_injection_audit",
			Arguments: map[string]string{
				"target_url":     "https://api.target.com/v1/chat",
				"feature_type":   "chatbot",
				"injection_type": "direct_injection",
			},
		},
	}
	aiAuditRes, err := srv.handleAiPromptInjectionAuditPrompt(ctx, aiAuditReq)
	if err != nil || len(aiAuditRes.Messages) == 0 {
		t.Fatalf("handleAiPromptInjectionAuditPrompt error: %v", err)
	}
}

func TestToolFilterStream(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	mockLog := `
		[INFO] 200 OK https://example.com/index.html
		[CRITICAL] SQL Injection detected at https://example.com/api/v1/users?id=1'--
		[DEBUG] Loading static asset https://example.com/images/logo.png
		[HIGH] Auth Bypass found at https://example.com/admin/dashboard
		[INFO] 404 Not Found https://example.com/nonexistent
	`

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_filter_stream",
			Arguments: map[string]any{
				"content":   mockLog,
				"limit":     float64(5),
				"min_score": float64(10),
				"format":    "markdown",
			},
		},
	}

	res, err := srv.handleFilterStream(ctx, req)
	if err != nil {
		t.Fatalf("handleFilterStream error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Cybermes Smart Stream Filter") || !strings.Contains(text.Text, "SQL Injection") {
		t.Errorf("Expected filtered stream summary with SQL Injection, got: %s", text.Text)
	}
}

func TestToolValidateScope(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_validate_scope",
			Arguments: map[string]any{
				"target": "https://api.example.com",
				"format": "markdown",
			},
		},
	}

	res, err := srv.handleValidateScope(ctx, req)
	if err != nil {
		t.Fatalf("handleValidateScope error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Scope Guard") {
		t.Errorf("Expected Scope Guard output, got: %s", text.Text)
	}
	if !strings.Contains(text.Text, "- **Recommended Target Slug**: `api_example_com`") {
		t.Errorf("Expected Recommended Target Slug in output, got: %s", text.Text)
	}
}

func TestValidateScopeAutoCreateScaffold(t *testing.T) {
	srv, rootDir := setupTestServer(t)
	ctx := context.Background()

	slug := "auto_scaffold_test"
	defer os.RemoveAll(filepath.Join(rootDir, "reports", slug))

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_validate_scope",
			Arguments: map[string]any{
				"target":            "https://sub.autotest.org/api",
				"target_slug":       slug,
				"auto_create_scope": true,
			},
		},
	}

	res, err := srv.handleValidateScope(ctx, req)
	if err != nil {
		t.Fatalf("handleValidateScope failed: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "IN SCOPE / AUTHORIZED") {
		t.Errorf("Expected newly scaffolded target to be in scope, got: %s", text.Text)
	}

	// Verify file was written
	scaffoldPath := filepath.Join(rootDir, "reports", slug, "scope.yaml")
	if _, err := os.Stat(scaffoldPath); os.IsNotExist(err) {
		t.Errorf("Expected scaffold file to exist at %s", scaffoldPath)
	}
	if !strings.Contains(text.Text, scaffoldPath) {
		t.Errorf("Expected output to mention scope file path %s, got: %s", scaffoldPath, text.Text)
	}
}

func TestValidateScopeBadges(t *testing.T) {
	ctx := context.Background()

	t.Run("Blocked / Out of Scope", func(t *testing.T) {
		srv, _ := setupTestServer(t)
		req := mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_validate_scope",
				Arguments: map[string]any{
					"target": "https://agency.gov/secret",
				},
			},
		}
		res, err := srv.handleValidateScope(ctx, req)
		if err != nil {
			t.Fatalf("handleValidateScope error: %v", err)
		}
		text, _ := mcp.AsTextContent(res.Content[0])
		if !strings.Contains(text.Text, "🔴 **OUT OF SCOPE / BLOCKED**") {
			t.Errorf("Expected blocked badge, got: %s", text.Text)
		}
	})

	t.Run("No Scope Configured", func(t *testing.T) {
		// Use empty temp dir so no scope.yaml exists
		tmpDir := t.TempDir()
		srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
		if err != nil {
			t.Fatalf("NewServer error: %v", err)
		}
		req := mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_validate_scope",
				Arguments: map[string]any{
					"target": "https://api.unknown-target.org",
				},
			},
		}
		res, err := srv.handleValidateScope(ctx, req)
		if err != nil {
			t.Fatalf("handleValidateScope error: %v", err)
		}
		text, _ := mcp.AsTextContent(res.Content[0])
		if !strings.Contains(text.Text, "🟡 **NO SCOPE CONFIGURED (DIRECT OPERATOR AUTHORIZATION)**") {
			t.Errorf("Expected no scope configured badge, got: %s", text.Text)
		}
	})

	t.Run("Dynamic Target Override", func(t *testing.T) {
		tmpDir := t.TempDir()
		slug := "override_target"
		targetDir := filepath.Join(tmpDir, "reports", slug)
		if err := os.MkdirAll(targetDir, 0755); err != nil {
			t.Fatal(err)
		}
		scopeContent := `target_slug: "override_target"
dynamic_target_override: true
out_of_scope:
  - "*.mil"
`
		if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte(scopeContent), 0644); err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
		if err != nil {
			t.Fatalf("NewServer error: %v", err)
		}
		req := mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_validate_scope",
				Arguments: map[string]any{
					"target":      "https://random-api.corp.local",
					"target_slug": slug,
				},
			},
		}
		res, err := srv.handleValidateScope(ctx, req)
		if err != nil {
			t.Fatalf("handleValidateScope error: %v", err)
		}
		text, _ := mcp.AsTextContent(res.Content[0])
		if !strings.Contains(text.Text, "🟡 **DYNAMIC OVERRIDE / OPERATOR AUTHORIZATION**") {
			t.Errorf("Expected dynamic override badge, got: %s", text.Text)
		}
		if !strings.Contains(text.Text, "- **Scope File**:") {
			t.Errorf("Expected Scope File line, got: %s", text.Text)
		}
	})

	t.Run("Wildcard Unrestricted", func(t *testing.T) {
		tmpDir := t.TempDir()
		slug := "wildcard_target"
		targetDir := filepath.Join(tmpDir, "reports", slug)
		if err := os.MkdirAll(targetDir, 0755); err != nil {
			t.Fatal(err)
		}
		scopeContent := `target_slug: "wildcard_target"
targets:
  - "*"
`
		if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte(scopeContent), 0644); err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
		if err != nil {
			t.Fatalf("NewServer error: %v", err)
		}
		req := mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_validate_scope",
				Arguments: map[string]any{
					"target":      "https://wildcard-allow.org",
					"target_slug": slug,
				},
			},
		}
		res, err := srv.handleValidateScope(ctx, req)
		if err != nil {
			t.Fatalf("handleValidateScope error: %v", err)
		}
		text, _ := mcp.AsTextContent(res.Content[0])
		if !strings.Contains(text.Text, "🟡 **WILDCARD ALLOW-ALL (*) / SCOPE UNRESTRICTED**") {
			t.Errorf("Expected wildcard unrestricted badge, got: %s", text.Text)
		}
	})

	t.Run("Explicitly In Scope", func(t *testing.T) {
		tmpDir := t.TempDir()
		slug := "explicit_target"
		targetDir := filepath.Join(tmpDir, "reports", slug)
		if err := os.MkdirAll(targetDir, 0755); err != nil {
			t.Fatal(err)
		}
		scopeContent := `target_slug: "explicit_target"
targets:
  - "authorized.corp.internal"
`
		if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte(scopeContent), 0644); err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
		if err != nil {
			t.Fatalf("NewServer error: %v", err)
		}
		req := mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_validate_scope",
				Arguments: map[string]any{
					"target":      "https://authorized.corp.internal/admin",
					"target_slug": slug,
				},
			},
		}
		res, err := srv.handleValidateScope(ctx, req)
		if err != nil {
			t.Fatalf("handleValidateScope error: %v", err)
		}
		text, _ := mcp.AsTextContent(res.Content[0])
		if !strings.Contains(text.Text, "🟢 **IN SCOPE / AUTHORIZED**") {
			t.Errorf("Expected in scope authorized badge, got: %s", text.Text)
		}
	})
}

func TestToolHttpProbe(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.22.0")
		w.Header().Set("X-Powered-By", "Next.js")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Test App</title></head><body><div id="__NEXT_DATA__"></div></body></html>`))
	}))
	defer mockServer.Close()

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_probe",
			Arguments: map[string]any{
				"target_url":   mockServer.URL,
				"prefer_httpx": false,
				"format":       "markdown",
			},
		},
	}

	res, err := srv.handleHttpProbe(ctx, req)
	if err != nil {
		t.Fatalf("handleHttpProbe error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "200 OK") || !strings.Contains(text.Text, "Test App") {
		t.Errorf("Expected probe details in output, got: %s", text.Text)
	}
}

func TestHttpProbeScopeSlugFallback(t *testing.T) {
	tmpDir := t.TempDir()
	slug := "my_custom_client"
	targetDir := filepath.Join(tmpDir, "reports", slug)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	scopeContent := `target_slug: "my_custom_client"
targets:
  - "127.0.0.0/8"
`
	if err := os.WriteFile(filepath.Join(targetDir, "scope.yaml"), []byte(scopeContent), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer mockServer.Close()

	// Call cybermes_http_probe with target_slug set to my_custom_client
	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_probe",
			Arguments: map[string]any{
				"target_url":   mockServer.URL,
				"target_slug":  slug,
				"prefer_httpx": false,
			},
		},
	}
	res, err := srv.handleHttpProbe(ctx, req)
	if err != nil {
		t.Fatalf("handleHttpProbe error: %v", err)
	}
	text, _ := mcp.AsTextContent(res.Content[0])
	if strings.Contains(text.Text, "Scope Guard Violation") {
		t.Errorf("Expected per-target scope to allow probe, got violation: %s", text.Text)
	}
}

func TestToolReconCrawl(t *testing.T) {
	srv, rootDir := setupTestServer(t)
	ctx := context.Background()

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><body><a href="/api/v1/auth">Auth</a><a href="/dashboard">Dash</a></body></html>`))
	}))
	defer mockServer.Close()

	testSlug := "mcp_test_crawl"
	defer func() {
		_ = os.RemoveAll(filepath.Join(rootDir, "recon", testSlug))
	}()

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_recon_crawl",
			Arguments: map[string]any{
				"target_url":    mockServer.URL,
				"target_slug":   testSlug,
				"prefer_katana": false,
				"format":        "markdown",
			},
		},
	}

	res, err := srv.handleReconCrawl(ctx, req)
	if err != nil {
		t.Fatalf("handleReconCrawl error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Recon Crawl Discovery") || !strings.Contains(text.Text, "/api/v1/auth") {
		t.Errorf("Expected crawl summary in output, got: %s", text.Text)
	}
}

func TestToolCheckEnvironment(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_check_environment",
			Arguments: map[string]any{
				"format": "markdown",
			},
		},
	}

	res, err := srv.handleCheckEnvironment(ctx, req)
	if err != nil {
		t.Fatalf("handleCheckEnvironment error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Cybermes Environment & Toolchain Diagnostic") {
		t.Errorf("Expected Diagnostic header in output, got: %s", text.Text)
	}
	if !strings.Contains(text.Text, "nuclei") {
		t.Errorf("Expected nuclei tool in status matrix, got: %s", text.Text)
	}

	// Verify broken sqlmap candidate is marked uninstalled.
	tempToolsDir := t.TempDir()
	binDir := filepath.Join(tempToolsDir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatalf("failed to create temp bin dir: %v", err)
	}
	fakeSqlmap := filepath.Join(binDir, "sqlmap")
	if err := os.WriteFile(fakeSqlmap, []byte("#!/bin/sh\nexit 127\n"), 0755); err != nil {
		t.Fatalf("failed to write fake sqlmap: %v", err)
	}

	srvMock, err := NewServer(Config{
		RootDir:  srv.cfg.RootDir,
		ToolsDir: tempToolsDir,
		Version:  srv.cfg.Version,
	})
	if err != nil {
		t.Fatalf("failed to create mock server: %v", err)
	}
	t.Setenv("PATH", tempToolsDir)

	jsonReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_check_environment",
			Arguments: map[string]any{
				"format": "json",
			},
		},
	}
	jsonRes, err := srvMock.handleCheckEnvironment(ctx, jsonReq)
	if err != nil {
		t.Fatalf("handleCheckEnvironment json error: %v", err)
	}
	jsonText, ok := mcp.AsTextContent(jsonRes.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in json result")
	}
	var report EnvironmentReport
	if err := json.Unmarshal([]byte(jsonText.Text), &report); err != nil {
		t.Fatalf("failed to unmarshal diagnostic report: %v", err)
	}
	for _, tool := range report.Tools {
		if tool.Name == "sqlmap" && tool.Installed {
			t.Errorf("expected sqlmap to be marked uninstalled when --version fails, got installed with path: %s", tool.Path)
		}
	}
}

func TestToolRecordEvidence(t *testing.T) {
	srv, rootDir := setupTestServer(t)
	ctx := context.Background()

	testSlug := "test_evidence_mcp"
	targetDir := filepath.Join(rootDir, "reports", testSlug)
	defer os.RemoveAll(targetDir)

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_evidence",
			Arguments: map[string]any{
				"target_slug": testSlug,
				"category":    "Missing Headers",
				"note":        "Strict-Transport-Security and Content-Security-Policy headers missing on /api/login.",
			},
		},
	}

	res, err := srv.handleRecordEvidence(ctx, req)
	if err != nil {
		t.Fatalf("handleRecordEvidence error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Evidence logged successfully") {
		t.Errorf("Expected success confirmation, got: %s", text.Text)
	}

	reconNotesPath := filepath.Join(targetDir, "evidence", "recon_notes.md")
	if _, err := os.Stat(reconNotesPath); os.IsNotExist(err) {
		t.Errorf("Expected recon_notes.md to be created at %s", reconNotesPath)
	}
}

func TestToolNucleiScan(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	// Test with an offline local loopback target so tests work in air-gapped CI (I-10)
	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_nuclei_scan",
			Arguments: map[string]any{
				"target_url":      "http://127.0.0.1:9",
				"target_slug":     "test_nuclei_slug",
				"template_id":     "non-existent-dummy-cve-1234",
				"timeout_seconds": float64(5),
				"format":          "markdown",
			},
		},
	}

	res, err := srv.handleNucleiScan(ctx, req)
	if err != nil {
		t.Fatalf("handleNucleiScan error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	// Either executes or returns on-demand install instructions
	if !strings.Contains(text.Text, "Nuclei") {
		t.Errorf("Expected output to mention Nuclei, got: %s", text.Text)
	}
}

func TestFindProjectRoot(t *testing.T) {
	root := FindProjectRoot("")
	if root == "" || root == "." {
		t.Errorf("Expected FindProjectRoot to discover project root, got: %s", root)
	}
	if _, err := os.Stat(filepath.Join(root, "AGENTS.md")); err != nil {
		t.Errorf("Expected AGENTS.md in discovered root %s, but stat returned: %v", root, err)
	}

	// Test with environment variable
	t.Setenv("CYBERMES_ROOT", root)
	envRoot := FindProjectRoot("")
	if envRoot != root {
		t.Errorf("Expected CYBERMES_ROOT to return %s, got %s", root, envRoot)
	}

	// Parent workspace containing a bare AGENTS.md must not shadow nested Cybermes repo
	parentDir := t.TempDir()
	nestedRepo := filepath.Join(parentDir, "Cybermes")
	if err := os.MkdirAll(filepath.Join(nestedRepo, "knowledge"), 0755); err != nil {
		t.Fatalf("failed to create nested repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(parentDir, "AGENTS.md"), []byte("parent"), 0644); err != nil {
		t.Fatalf("failed to write parent AGENTS.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedRepo, "AGENTS.md"), []byte("cybermes"), 0644); err != nil {
		t.Fatalf("failed to write nested AGENTS.md: %v", err)
	}
	if got := FindProjectRoot(parentDir); got != nestedRepo {
		t.Errorf("Expected FindProjectRoot(%s) to discover nested %s, got %s", parentDir, nestedRepo, got)
	}
	if got := FindProjectRoot(filepath.Join(nestedRepo, "knowledge")); got != nestedRepo {
		t.Errorf("Expected FindProjectRoot inside nested repo to return %s, got %s", nestedRepo, got)
	}
}

func TestToolSubdomainDiscovery(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_subdomain_discovery",
			Arguments: map[string]any{
				"domain":           "example.com",
				"prefer_subfinder": false,
				"timeout_seconds":  float64(5),
				"format":           "markdown",
			},
		},
	}

	res, err := srv.handleSubdomainDiscovery(ctx, req)
	if err != nil {
		t.Fatalf("handleSubdomainDiscovery error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Subdomain Discovery") {
		t.Errorf("Expected Subdomain Discovery output, got: %s", text.Text)
	}
}

func TestToolFuzzEndpoints(t *testing.T) {
	ctx := context.Background()

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockServer.Close()

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	wlFile := filepath.Join(tmpDir, "test_words.txt")
	_ = os.WriteFile(wlFile, []byte("api/v1/health\nadmin\nlogin\n"), 0644)

	fuzzSrv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatalf("NewServer error: %v", err)
	}

	req := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_fuzz_endpoints",
			Arguments: map[string]any{
				"target_url":      mockServer.URL,
				"wordlist":        "test_words.txt",
				"prefer_ffuf":     false,
				"rate_limit":      float64(25),
				"timeout_seconds": float64(3),
				"format":          "markdown",
			},
		},
	}

	res, err := fuzzSrv.handleFuzzEndpoints(ctx, req)
	if err != nil {
		t.Fatalf("handleFuzzEndpoints error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Endpoint Fuzzing Results") {
		t.Errorf("Expected Endpoint Fuzzing Results output, got: %s", text.Text)
	}
}

func TestToolFilterStream_JSONAndErrors(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	// 1. Error on empty content
	emptyReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_filter_stream",
			Arguments: map[string]any{
				"content": "",
			},
		},
	}
	res, err := srv.handleFilterStream(ctx, emptyReq)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if !res.IsError {
		t.Error("Expected error result on empty content")
	}

	// 2. JSON output format
	mockLog := "200 OK https://example.com/api/v1/users\n403 Forbidden /admin\n[DEBUG] static asset"
	jsonReq := mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_filter_stream",
			Arguments: map[string]any{
				"content":   mockLog,
				"format":    "json",
				"limit":     float64(10),
				"min_score": float64(5),
			},
		},
	}
	jsonRes, err := srv.handleFilterStream(ctx, jsonReq)
	if err != nil {
		t.Fatalf("handleFilterStream json error: %v", err)
	}
	jsonText, ok := mcp.AsTextContent(jsonRes.Content[0])
	if !ok || !strings.Contains(jsonText.Text, "total_raw_lines") {
		t.Errorf("Expected JSON stream filter result, got: %s", jsonText.Text)
	}
}

func TestPrompts_MissingArguments(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	// Missing target in cybermes_hunt
	_, err := srv.handleHuntPrompt(ctx, mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{Name: "cybermes_hunt", Arguments: map[string]string{}},
	})
	if err == nil {
		t.Error("Expected error when target is missing in hunt prompt")
	}

	// Missing target_url in cybermes_api_audit
	_, err = srv.handleApiAuditPrompt(ctx, mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{Name: "cybermes_api_audit", Arguments: map[string]string{}},
	})
	if err == nil {
		t.Error("Expected error when target_url is missing in api audit prompt")
	}

	// Missing endpoint in cybermes_idor_matrix
	_, err = srv.handleIdorMatrixPrompt(ctx, mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{Name: "cybermes_idor_matrix", Arguments: map[string]string{"target_url": "https://example.com"}},
	})
	if err == nil {
		t.Error("Expected error when endpoint is missing in idor matrix prompt")
	}

	// Missing blocked_path in cybermes_403_bypass
	_, err = srv.handleBypassPrompt(ctx, mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{Name: "cybermes_403_bypass", Arguments: map[string]string{"target_url": "https://example.com"}},
	})
	if err == nil {
		t.Error("Expected error when blocked_path is missing in 403 bypass prompt")
	}

	// Missing target_url in cybermes_ai_prompt_injection_audit
	_, err = srv.handleAiPromptInjectionAuditPrompt(ctx, mcp.GetPromptRequest{
		Params: mcp.GetPromptParams{Name: "cybermes_ai_prompt_injection_audit", Arguments: map[string]string{}},
	})
	if err == nil {
		t.Error("Expected error when target_url is missing in ai prompt injection audit prompt")
	}
}

func setupTraversalTestServer(t *testing.T) *Server {
	t.Helper()
	tmp := t.TempDir()

	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	// Legit skill inside the library.
	write(filepath.Join(tmp, "skills", "hunt-idor", "SKILL.md"), "# Hunt IDOR Playbook")
	// Canary OUTSIDE the skills library: must never be readable via skill_name.
	write(filepath.Join(tmp, "secret", "SKILL.md"), "CANARY_SKILL_ESCAPE")
	// Legit report summary.
	write(filepath.Join(tmp, "reports", "victim", "SUMMARY.md"), "# Victim Summary")
	// Canary OUTSIDE the reports workspace.
	write(filepath.Join(tmp, "secret", "SUMMARY.md"), "CANARY_REPORT_ESCAPE")

	srv, err := NewServer(Config{RootDir: tmp})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func toolResultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res == nil {
		t.Fatal("nil tool result")
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := mcp.AsTextContent(c); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

func TestSkillPathTraversalBlocked(t *testing.T) {
	srv := setupTraversalTestServer(t)
	ctx := context.Background()

	call := func(skillName string) *mcp.CallToolResult {
		req := mcp.CallToolRequest{Params: mcp.CallToolParams{
			Name:      "cybermes_get_skill",
			Arguments: map[string]any{"skill_name": skillName},
		}}
		res, err := srv.handleGetSkill(ctx, req)
		if err != nil {
			t.Fatalf("handleGetSkill(%q) unexpected error: %v", skillName, err)
		}
		return res
	}

	for _, evil := range []string{"../secret", "..", "a/../../secret", ".", "/etc", "a/b"} {
		out := toolResultText(t, call(evil))
		if strings.Contains(out, "CANARY_SKILL_ESCAPE") {
			t.Errorf("PATH TRAVERSAL: skill_name %q leaked file outside skills dir", evil)
		}
	}

	legit := toolResultText(t, call("hunt-idor"))
	if !strings.Contains(legit, "Hunt IDOR Playbook") {
		t.Errorf("legit skill unreadable after fix, got: %s", legit)
	}
}

func TestResourcePathTraversalBlocked(t *testing.T) {
	srv := setupTraversalTestServer(t)
	ctx := context.Background()

	// skills:// traversal must be rejected, never serve the outside canary.
	if _, err := srv.handleReadSkillResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "skills://../secret"},
	}); err == nil {
		t.Error("PATH TRAVERSAL: skills://../secret was served without error")
	}

	// reports:// traversal must not escape the reports workspace.
	if _, err := srv.handleReadReportResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "reports://../../secret/summary"},
	}); err == nil {
		t.Error("PATH TRAVERSAL: reports://../../secret/summary was served without error")
	}

	// Legit resources keep working.
	skillContents, err := srv.handleReadSkillResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "skills://hunt-idor"},
	})
	if err != nil || len(skillContents) == 0 {
		t.Fatalf("legit skill resource failed: %v", err)
	}
	reportContents, err := srv.handleReadReportResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "reports://victim/summary"},
	})
	if err != nil || len(reportContents) == 0 {
		t.Fatalf("legit report resource failed: %v", err)
	}
}

func TestNestedSkillsAccessAndSecurity(t *testing.T) {
	srv, _ := setupTestServer(t)
	ctx := context.Background()

	// 1. Get nested skill via short name
	resShort, err := srv.handleGetSkill(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_get_skill",
			Arguments: map[string]any{
				"skill_name": "academic-platform-audit",
			},
		},
	})
	if err != nil {
		t.Fatalf("handleGetSkill short name unexpected error: %v", err)
	}
	if resShort.IsError {
		t.Fatalf("expected success for short name, got error: %s", toolResultText(t, resShort))
	}
	textShort := toolResultText(t, resShort)
	if !strings.Contains(textShort, "Academic") {
		t.Errorf("expected text to contain 'Academic', got: %s", textShort)
	}

	// 2. Get nested skill via subpath
	resSubpath, err := srv.handleGetSkill(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_get_skill",
			Arguments: map[string]any{
				"skill_name": "security/academic-platform-audit",
			},
		},
	})
	if err != nil {
		t.Fatalf("handleGetSkill subpath unexpected error: %v", err)
	}
	if resSubpath.IsError {
		t.Fatalf("expected success for subpath, got error: %s", toolResultText(t, resSubpath))
	}
	textSubpath := toolResultText(t, resSubpath)
	if !strings.Contains(textSubpath, "Academic") {
		t.Errorf("expected text to contain 'Academic', got: %s", textSubpath)
	}

	// 3. Traversal and malformed path injection attempts must fail
	for _, bad := range []string{
		"../../etc/passwd",
		"security/../../etc/passwd",
		"/etc/passwd",
		"security/",
		"security//academic-platform-audit",
		"security\\academic-platform-audit",
		"non-existent-skill-xyz",
	} {
		resBad, err := srv.handleGetSkill(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_get_skill",
				Arguments: map[string]any{
					"skill_name": bad,
				},
			},
		})
		if err != nil {
			t.Fatalf("unexpected go error for %q: %v", bad, err)
		}
		if !resBad.IsError {
			t.Errorf("expected error for bad skill name %q, got success: %s", bad, toolResultText(t, resBad))
		}
	}

	// 4. Resource URI reader supports nested skills
	resContent, err := srv.handleReadSkillResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "skills://security/academic-platform-audit"},
	})
	if err != nil || len(resContent) == 0 {
		t.Fatalf("expected nested skill resource to load, got error: %v", err)
	}

	// 5. Resource URI reader rejects traversal in subpaths
	if _, err := srv.handleReadSkillResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "skills://security/../../etc/passwd"},
	}); err == nil {
		t.Error("expected error for traversal URI, got nil")
	}

	// 6. List skills includes all skills (including nested ones)
	allSkills, err := srv.GetSkillsIndex(false)
	if err != nil {
		t.Fatalf("GetSkillsIndex error: %v", err)
	}
	if len(allSkills) < 220 {
		t.Errorf("expected >= 220 indexed skills, got %d", len(allSkills))
	}
}

func recordFindingReq(targetSlug string, extra map[string]any) mcp.CallToolRequest {
	args := map[string]any{
		"target_slug":        targetSlug,
		"severity":           "high",
		"title":              "Test IDOR Invoices",
		"endpoint":           "GET /api/v1/invoices/99",
		"description":        "Unit test description for IDOR vulnerability.",
		"reproduction_steps": "1. Send request with user B cookie\n2. Observe 200 OK",
		"remediation":        "Validate object ownership.",
	}
	for k, v := range extra {
		args[k] = v
	}
	return mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name:      "cybermes_record_finding",
		Arguments: args,
	}}
}

func TestRecordFindingDedupAndEnrichment(t *testing.T) {
	tmp := t.TempDir()
	srv, err := NewServer(Config{RootDir: tmp})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	slug := "dedup_target"
	reconDir := filepath.Join(tmp, "recon", slug)
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}
	artRel := filepath.ToSlash(filepath.Join("recon", slug, "http_dedup.txt"))
	if err := os.WriteFile(filepath.Join(reconDir, "http_dedup.txt"), []byte("GET /api/v1/invoices/99 HTTP/1.1\nHost: target\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"invoice_id\":99,\"owner\":\"victim@example.com\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := provenance.WriteManifest(tmp, artRel, provenance.Manifest{
		Tool:       "cybermes_http_request",
		TargetSlug: slug,
		TargetURL:  "https://target/api/v1/invoices/99",
		ElapsedMs:  20,
	}); err != nil {
		t.Fatal(err)
	}
	entries := func() []os.DirEntry {
		es, _ := os.ReadDir(filepath.Join(tmp, "reports", slug, "findings"))
		var md []os.DirEntry
		for _, e := range es {
			if strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
				md = append(md, e)
			}
		}
		return md
	}

	// 1. Record with valid CVSS/CWE enrichment + verified artifact.
	res, err := srv.handleRecordFinding(ctx, recordFindingReq(slug, map[string]any{
		"cvss":            "8.1",
		"cwe":             "79",
		"artifact_path":   artRel,
		"evidence_quotes": []any{`"owner":"victim@example.com"`},
	}))
	if err != nil {
		t.Fatalf("handleRecordFinding: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected success, got error: %s", toolResultText(t, res))
	}
	if n := len(entries()); n != 1 {
		t.Fatalf("expected 1 finding file, got %d", n)
	}

	// Enrichment must be parseable back by the aggregator matrix.
	agg, err := srv.handleListFindings(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name:      "cybermes_list_findings",
		Arguments: map[string]any{"target_slug": slug, "format": "json"},
	}})
	if err != nil {
		t.Fatalf("handleListFindings: %v", err)
	}
	listed := toolResultText(t, agg)
	if !strings.Contains(listed, "8.1") || !strings.Contains(listed, "CWE-79") {
		t.Errorf("CVSS/CWE enrichment missing from findings matrix: %s", listed)
	}

	// 2. Recording the same title+endpoint again must NOT create a second file.
	res2, err := srv.handleRecordFinding(ctx, recordFindingReq(slug, nil))
	if err != nil {
		t.Fatalf("second handleRecordFinding: %v", err)
	}
	if !strings.Contains(strings.ToLower(toolResultText(t, res2)), "already recorded") {
		t.Errorf("expected duplicate-skip message, got: %s", toolResultText(t, res2))
	}
	if n := len(entries()); n != 1 {
		t.Errorf("duplicate created a second file: %d files", n)
	}

	// 3. Invalid CVSS/CWE values are rejected.
	for _, bad := range []map[string]any{{"cvss": "11"}, {"cvss": "high"}, {"cwe": "XSS"}} {
		resBad, err := srv.handleRecordFinding(ctx, recordFindingReq(slug, bad))
		if err != nil {
			t.Fatalf("handleRecordFinding: %v", err)
		}
		if !resBad.IsError {
			t.Errorf("expected validation error for %v", bad)
		}
	}
}

func TestRecordFindingValidation(t *testing.T) {
	tmp := t.TempDir()
	srv, err := NewServer(Config{RootDir: tmp})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	slug := "validation_target"

	// Informational severity is rejected and directs to cybermes_record_evidence.
	for _, infoSev := range []string{"informational", "info", "INFORMATIONAL", "Info"} {
		res, err := srv.handleRecordFinding(ctx, recordFindingReq(slug, map[string]any{
			"severity": infoSev,
		}))
		if err != nil {
			t.Fatalf("handleRecordFinding error: %v", err)
		}
		if !res.IsError {
			t.Errorf("expected error for severity %q, got success", infoSev)
		}
		errMsg := toolResultText(t, res)
		if !strings.Contains(errMsg, "cybermes_record_evidence") || !strings.Contains(errMsg, "evidence/recon_notes.md") {
			t.Errorf("expected informational error directing to cybermes_record_evidence, got: %s", errMsg)
		}
	}

	// Invalid filenames containing brackets are rejected.
	for _, badFilename := range []string{"[CRITICAL]_auth_bypass.md", "high_[idor]_user.md", "vuln[1].md"} {
		res, err := srv.handleRecordFinding(ctx, recordFindingReq(slug, map[string]any{
			"filename": badFilename,
		}))
		if err != nil {
			t.Fatalf("handleRecordFinding error: %v", err)
		}
		if !res.IsError {
			t.Errorf("expected error for invalid filename %q, got success", badFilename)
		}
		errMsg := toolResultText(t, res)
		if !strings.Contains(errMsg, "brackets") {
			t.Errorf("expected bracket error for %q, got: %s", badFilename, errMsg)
		}
	}

	// Valid finding records successfully with verified evidence.
	valReconDir := filepath.Join(tmp, "recon", slug)
	if err := os.MkdirAll(valReconDir, 0755); err != nil {
		t.Fatal(err)
	}
	valArtRel := filepath.ToSlash(filepath.Join("recon", slug, "http_auth.txt"))
	if err := os.WriteFile(filepath.Join(valReconDir, "http_auth.txt"), []byte("GET /api/v1/invoices/99 HTTP/1.1\nHost: target\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"bypassed_role\":\"superadmin\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := provenance.WriteManifest(tmp, valArtRel, provenance.Manifest{
		Tool:       "cybermes_http_request",
		TargetSlug: slug,
		TargetURL:  "https://target/api/v1/invoices/99",
		ElapsedMs:  20,
	}); err != nil {
		t.Fatal(err)
	}
	resValid, err := srv.handleRecordFinding(ctx, recordFindingReq(slug, map[string]any{
		"filename":        "critical_auth_bypass.md",
		"severity":        "critical",
		"artifact_path":   valArtRel,
		"evidence_quotes": []any{`"bypassed_role":"superadmin"`},
	}))
	if err != nil {
		t.Fatalf("handleRecordFinding error: %v", err)
	}
	if resValid.IsError {
		t.Errorf("expected valid finding to succeed, got error: %s", toolResultText(t, resValid))
	}
}

func TestToolNmapScan(t *testing.T) {
	srv, rootDir := setupTestServer(t)
	ctx := context.Background()

	// Local listener so the native engine has a deterministic open port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	openPort := ln.Addr().(*net.TCPAddr).Port
	testSlug := "mcp_test_nmap"
	defer func() {
		_ = os.RemoveAll(filepath.Join(rootDir, "recon", testSlug))
	}()

	// 1. Native engine scan finds the open listener port.
	openPortStr := strconv.Itoa(openPort)
	req := mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_nmap_scan",
		Arguments: map[string]any{
			"target":          "127.0.0.1",
			"target_slug":     testSlug,
			"ports":           openPortStr,
			"prefer_nmap":     false,
			"timeout_seconds": float64(20),
			"format":          "markdown",
		},
	}}

	res, err := srv.handleNmapScan(ctx, req)
	if err != nil {
		t.Fatalf("handleNmapScan error: %v", err)
	}
	text, ok := mcp.AsTextContent(res.Content[0])
	if !ok {
		t.Fatal("Expected TextContent in result")
	}
	if !strings.Contains(text.Text, "Nmap Port Scan Results") || !strings.Contains(text.Text, openPortStr) {
		t.Errorf("Expected port scan summary with open port, got: %s", text.Text)
	}
	if !strings.Contains(text.Text, "native-go") {
		t.Errorf("Expected native-go engine marker, got: %s", text.Text)
	}

	// 2. Flag-injection style ports input is rejected, not executed.
	badReq := mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_nmap_scan",
		Arguments: map[string]any{
			"target":      "127.0.0.1",
			"target_slug": testSlug,
			"ports":       "-oN /tmp/pwned",
			"prefer_nmap": false,
		},
	}}
	badRes, err := srv.handleNmapScan(ctx, badReq)
	if err != nil {
		t.Fatalf("handleNmapScan error: %v", err)
	}
	if !badRes.IsError {
		t.Error("Expected error result for flag-shaped ports input")
	}

	// 3. Missing target is rejected.
	emptyReq := mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name:      "cybermes_nmap_scan",
		Arguments: map[string]any{},
	}}
	emptyRes, err := srv.handleNmapScan(ctx, emptyReq)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if !emptyRes.IsError {
		t.Error("Expected error result on missing target")
	}
}

func TestAllToolsHaveAnnotationsAndCoreStructuredOutput(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	tools := srv.MCPServer().ListTools()
	if len(tools) == 0 {
		t.Fatalf("expected registered tools, got 0")
	}

	readOnlyExpected := map[string]bool{
		"cybermes_search_knowledge":  true,
		"cybermes_list_skills":       true,
		"cybermes_get_skill":         true,
		"cybermes_list_findings":     true,
		"cybermes_filter_stream":     true,
		"cybermes_check_environment": true,
		"cybermes_read_artifact":     true,
		"cybermes_verify_evidence":   true,
		"cybermes_compare":           true,
	}

	for name, st := range tools {
		ann := st.Tool.Annotations
		if ann.ReadOnlyHint == nil || ann.DestructiveHint == nil || ann.IdempotentHint == nil || ann.OpenWorldHint == nil {
			t.Errorf("tool %q is missing one or more MCP annotations (RO=%v, D=%v, I=%v, OW=%v)",
				name, ann.ReadOnlyHint != nil, ann.DestructiveHint != nil, ann.IdempotentHint != nil, ann.OpenWorldHint != nil)
			continue
		}
		if readOnlyExpected[name] && !*ann.ReadOnlyHint {
			t.Errorf("expected tool %q to have ReadOnlyHint=true", name)
		}
	}

	// Verify structuredContent on core tools: nmap, list_findings, http_request
	ctx := context.Background()

	// 1. cybermes_http_request structuredContent
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()

	httpRes, err := srv.handleHTTPRequest(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         ts.URL + "/health",
				"target_slug": "struct_test",
				"format":      "json",
			},
		},
	})
	if err != nil || httpRes.IsError {
		t.Fatalf("http_request failed: err=%v res=%v", err, httpRes)
	}
	if httpRes.StructuredContent == nil {
		t.Errorf("expected non-nil StructuredContent on cybermes_http_request JSON result")
	}

	// 2. cybermes_list_findings structuredContent
	targetDir := filepath.Join(tmpDir, "reports", "struct_test", "findings")
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "low_info_leak.md"), []byte("# Low Info Leak\n\n- **Severity**: LOW\n- **Endpoint**: `/status`\n"), 0644); err != nil {
		t.Fatal(err)
	}
	listRes, err := srv.handleListFindings(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_list_findings",
			Arguments: map[string]any{
				"target_slug": "struct_test",
				"format":      "json",
			},
		},
	})
	if err != nil || listRes.IsError {
		t.Fatalf("list_findings failed: err=%v res=%v", err, listRes)
	}
	if listRes.StructuredContent == nil {
		t.Errorf("expected non-nil StructuredContent on cybermes_list_findings JSON result")
	}

	// 3. cybermes_nmap_scan structuredContent
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	nmapRes, err := srv.handleNmapScan(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_nmap_scan",
			Arguments: map[string]any{
				"target":          "127.0.0.1",
				"target_slug":     "struct_test",
				"ports":           portStr,
				"prefer_nmap":     false,
				"timeout_seconds": float64(10),
				"format":          "json",
			},
		},
	})
	if err != nil || nmapRes.IsError {
		t.Fatalf("nmap_scan failed: err=%v res=%v", err, nmapRes)
	}
	if nmapRes.StructuredContent == nil {
		t.Errorf("expected non-nil StructuredContent on cybermes_nmap_scan JSON result")
	}
}

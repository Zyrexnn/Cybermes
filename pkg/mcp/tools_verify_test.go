package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cybermes/pkg/report"
	"cybermes/pkg/verify"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestVerifyEvidence_MCPTool(t *testing.T) {
	tmpDir := t.TempDir()
	rawHTTP := "GET /api/admin/export HTTP/1.1\nHost: target.local\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"users\":[\"alice@target.local\",\"bob@target.local\"]}\n"
	artPath := filepath.Join(tmpDir, "recon", "target_local", "http_100.txt")
	if err := os.MkdirAll(filepath.Dir(artPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artPath, []byte(rawHTTP), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(rawHTTP))
	hash := hex.EncodeToString(sum[:])

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	tool, ok := srv.MCPServer().ListTools()["cybermes_verify_evidence"]
	if !ok {
		t.Fatalf("expected cybermes_verify_evidence to be registered")
	}
	if tool.Tool.Annotations.ReadOnlyHint == nil || !*tool.Tool.Annotations.ReadOnlyHint {
		t.Errorf("expected ReadOnlyHint=true on cybermes_verify_evidence")
	}

	res, err := srv.handleVerifyEvidence(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_verify_evidence",
			Arguments: map[string]any{
				"target_slug":      "target_local",
				"artifact_path":    "recon/target_local/http_100.txt",
				"expected_sha256":  hash,
				"quotes":           []any{`"alice@target.local"`},
				"has_differential": true,
				"format":           "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleVerifyEvidence failed: err=%v res=%v", err, res)
	}
	text, _ := mcp.AsTextContent(res.Content[0])
	var out verify.VerifyResult
	if err := json.Unmarshal([]byte(text.Text), &out); err != nil {
		t.Fatalf("failed to decode json: %v", err)
	}
	if !out.Verified || out.PoELevel != 4 || out.ArtifactSHA256 != hash {
		t.Errorf("unexpected verify result: %+v", out)
	}

	// Traversal path must return tool error
	badRes, err := srv.handleVerifyEvidence(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_verify_evidence",
			Arguments: map[string]any{
				"artifact_path": "../../etc/passwd",
				"quotes":        []any{"root:x:0:0"},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !badRes.IsError {
		t.Errorf("expected traversal artifact_path to fail")
	}
}

func TestCompare_StatusContentTimingAndIdempotent(t *testing.T) {
	tmpDir := t.TempDir()
	reconDir := filepath.Join(tmpDir, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}

	writeArt := func(name, content string) string {
		p := filepath.Join(reconDir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(filepath.Join("recon", "acme", name))
	}

	base200 := writeArt("base200.txt", "GET /api/me HTTP/1.1\nHost: acme\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nDate: Mon, 01 Jan 2025 00:00:01 GMT\nX-Request-Id: req-1\nContent-Type: application/json\n\n{\"user\":\"user_a\"}\n")
	probe403 := writeArt("probe403.txt", "GET /api/admin HTTP/1.1\nHost: acme\n\n--- RESPONSE ---\nHTTP/1.1 403 Forbidden\nDate: Mon, 01 Jan 2025 00:00:02 GMT\nContent-Type: application/json\n\n{\"error\":\"forbidden\"}\n")
	probeUserB := writeArt("probeUserB.txt", "GET /api/me HTTP/1.1\nHost: acme\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nDate: Mon, 01 Jan 2025 00:00:03 GMT\nX-Request-Id: req-2\nContent-Type: application/json\n\n{\"user\":\"user_b\"}\n")
	sameVolatile := writeArt("sameVolatile.txt", "GET /api/me HTTP/1.1\nHost: acme\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nDate: Tue, 02 Jan 2025 12:34:56 GMT\nX-Request-Id: req-999\nETag: \"abc\"\nContent-Type: application/json\n\n{\"user\":\"user_a\"}\n")

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := srv.MCPServer().ListTools()["cybermes_compare"]; !ok {
		t.Fatalf("expected cybermes_compare to be registered")
	}

	callCompare := func(args map[string]any) compareResponse {
		t.Helper()
		res, err := srv.handleCompare(context.Background(), mcp.CallToolRequest{
			Params: mcp.CallToolParams{Name: "cybermes_compare", Arguments: args},
		})
		if err != nil || res.IsError {
			t.Fatalf("handleCompare failed: err=%v res=%v", err, res)
		}
		txt, _ := mcp.AsTextContent(res.Content[0])
		var out compareResponse
		if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
			t.Fatalf("decode compare JSON failed: %v", err)
		}
		return out
	}

	// 1. Status differential (200 vs 403)
	outStatus := callCompare(map[string]any{"baseline_path": base200, "probe_path": probe403})
	if outStatus.Verdict != "differential:status" || outStatus.StatusBaseline != 200 || outStatus.StatusProbe != 403 {
		t.Errorf("expected differential:status 200 vs 403, got %+v", outStatus)
	}

	// 2. Content differential (user_a vs user_b)
	outContent := callCompare(map[string]any{"baseline_path": base200, "probe_path": probeUserB})
	if outContent.Verdict != "differential:content" || outContent.BodyHashBaseline == outContent.BodyHashProbe {
		t.Errorf("expected differential:content with distinct hashes, got %+v", outContent)
	}

	// 3. Idempotent when only volatile headers differ
	outIdem := callCompare(map[string]any{"baseline_path": base200, "probe_path": sameVolatile})
	if outIdem.Verdict != "idempotent" || outIdem.BodyHashBaseline != outIdem.BodyHashProbe {
		t.Errorf("expected idempotent ignoring Date/X-Request-Id/ETag, got %+v", outIdem)
	}

	// 4. Timing differential (>= 1500ms)
	outTiming := callCompare(map[string]any{
		"baseline_path":       base200,
		"probe_path":          sameVolatile,
		"baseline_elapsed_ms": float64(120),
		"probe_elapsed_ms":    float64(2100),
		"timing_threshold_ms": float64(1500),
	})
	if outTiming.Verdict != "differential:timing" || outTiming.TimingDeltaMs != 1980 {
		t.Errorf("expected differential:timing delta=1980, got %+v", outTiming)
	}

	// 5. Rejects path outside recon/ and reports/
	badRes, err := srv.handleCompare(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_compare",
			Arguments: map[string]any{
				"baseline_path": "../../etc/passwd",
				"probe_path":    base200,
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !badRes.IsError {
		t.Errorf("expected outside path to be rejected")
	}
}

func TestRecordFinding_PoEGateEnforcement(t *testing.T) {
	tmpDir := t.TempDir()
	slug := "poe_acme"
	rawHTTP := "GET /api/invoices/99 HTTP/1.1\nHost: acme.local\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"invoice_id\":99,\"owner\":\"victim@acme.local\"}\n"
	artRel := "recon/poe_acme/http_idor.txt"
	artAbs := filepath.Join(tmpDir, filepath.FromSlash(artRel))
	if err := os.MkdirAll(filepath.Dir(artAbs), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artAbs, []byte(rawHTTP), 0600); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. HIGH severity WITHOUT evidence must be REJECTED and point to cybermes_record_evidence
	rejRes, err := srv.handleRecordFinding(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_finding",
			Arguments: map[string]any{
				"target_slug":        slug,
				"severity":           "high",
				"title":              "Unverified IDOR Claim",
				"endpoint":           "GET /api/invoices/99",
				"description":        "Claim without artifact",
				"reproduction_steps": "Guessing",
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !rejRes.IsError {
		t.Fatalf("expected high severity without evidence to be rejected")
	}
	rejText, _ := mcp.AsTextContent(rejRes.Content[0])
	if !strings.Contains(rejText.Text, "cybermes_record_evidence") {
		t.Errorf("expected rejection to direct to cybermes_record_evidence, got: %s", rejText.Text)
	}

	// 2. HIGH severity WITH valid artifact + quote must SUCCEED and persist PoE frontmatter
	okRes, err := srv.handleRecordFinding(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_finding",
			Arguments: map[string]any{
				"target_slug":          slug,
				"severity":             "high",
				"title":                "Verified IDOR Invoice Leak",
				"endpoint":             "GET /api/invoices/99",
				"description":          "Cross-tenant invoice exposure.",
				"reproduction_steps":   "1. Replay request as user B",
				"artifact_path":        artRel,
				"evidence_quotes":      []any{`"owner":"victim@acme.local"`},
				"has_differential":     true,
				"confidence_rationale": "Confirmed cross-account differential",
				"counterevidence":      "None",
			},
		},
	})
	if err != nil || okRes.IsError {
		t.Fatalf("expected verified high finding to succeed, err=%v res=%v", err, okRes)
	}

	findingPath := filepath.Join(tmpDir, "reports", slug, "findings", "high_verified_idor_invoice_leak.md")
	meta, err := report.ParseFindingFile(findingPath)
	if err != nil {
		t.Fatalf("failed parsing recorded finding: %v", err)
	}
	if meta.PoELevel != 4 || meta.VerificationStatus != "verified_differential" || meta.ArtifactPath != artRel {
		t.Errorf("expected PoE=4 verified_differential with artifact_path, got %+v", meta)
	}

	// 3. LOW severity WITHOUT evidence must SUCCEED with PoE <= 1 (unverified)
	lowRes, err := srv.handleRecordFinding(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_finding",
			Arguments: map[string]any{
				"target_slug":        slug,
				"severity":           "low",
				"title":              "Missing Cache Control Header",
				"endpoint":           "GET /static/app.js",
				"description":        "Minor hardening observation.",
				"reproduction_steps": "1. Observe response headers",
			},
		},
	})
	if err != nil || lowRes.IsError {
		t.Fatalf("expected low severity without quotes to succeed, err=%v res=%v", err, lowRes)
	}
	lowPath := filepath.Join(tmpDir, "reports", slug, "findings", "low_missing_cache_control_header.md")
	lowMeta, err := report.ParseFindingFile(lowPath)
	if err != nil {
		t.Fatalf("failed parsing low finding: %v", err)
	}
	if lowMeta.PoELevel > 1 || lowMeta.VerificationStatus != "unverified" {
		t.Errorf("expected low finding PoE<=1 unverified, got %+v", lowMeta)
	}
}

func TestRecordCoverage_UpsertAndAggregate(t *testing.T) {
	tmpDir := t.TempDir()
	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.MCPServer().ListTools()["cybermes_record_coverage"]; !ok {
		t.Fatalf("expected cybermes_record_coverage to be registered")
	}

	ctx := context.Background()
	slug := "cov_acme"

	// 1. Record IDOR finding_confirmed
	res1, err := srv.handleRecordCoverage(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_coverage",
			Arguments: map[string]any{
				"target_slug": slug,
				"vuln_class":  "idor",
				"endpoint":    "/api/invoices/{id}",
				"status":      "finding_confirmed",
				"notes":       "Verified cross-account access",
			},
		},
	})
	if err != nil || res1.IsError {
		t.Fatalf("first record_coverage failed: err=%v res=%v", err, res1)
	}

	// 2. Record SQLi tested_clean
	res2, err := srv.handleRecordCoverage(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_coverage",
			Arguments: map[string]any{
				"target_slug": slug,
				"vuln_class":  "sqli",
				"endpoint":    "/api/search",
				"status":      "tested_clean",
				"notes":       "Parameterized queries confirmed",
			},
		},
	})
	if err != nil || res2.IsError {
		t.Fatalf("second record_coverage failed: err=%v res=%v", err, res2)
	}

	// 3. Upsert same (vuln_class, endpoint) must update in place without duplicating
	res3, err := srv.handleRecordCoverage(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_coverage",
			Arguments: map[string]any{
				"target_slug": slug,
				"vuln_class":  "SQLI",
				"endpoint":    "/api/search",
				"status":      "blocked",
				"notes":       "WAF triggered on UNION payload",
			},
		},
	})
	if err != nil || res3.IsError {
		t.Fatalf("upsert record_coverage failed: err=%v res=%v", err, res3)
	}

	targetDir := filepath.Join(tmpDir, "reports", slug)
	summary, err := report.AggregateTarget(targetDir)
	if err != nil {
		t.Fatalf("AggregateTarget failed: %v", err)
	}
	if len(summary.Coverage) != 2 {
		t.Fatalf("expected 2 deduplicated coverage entries, got %d (%+v)", len(summary.Coverage), summary.Coverage)
	}

	summaryBytes, err := os.ReadFile(filepath.Join(targetDir, "SUMMARY.md"))
	if err != nil {
		t.Fatal(err)
	}
	sText := string(summaryBytes)
	if !strings.Contains(sText, "Testing Coverage") || !strings.Contains(sText, "finding_confirmed") || !strings.Contains(sText, "blocked") {
		t.Errorf("SUMMARY.md missing coverage section or statuses:\n%s", sText)
	}
}

func TestRecordFinding_CrossTargetIsolationAndInvalidSlug(t *testing.T) {
	tmpDir := t.TempDir()
	// Artifact belongs to target_a, NOT target_b
	artARel := "recon/target_a/http_1.txt"
	artAAbs := filepath.Join(tmpDir, filepath.FromSlash(artARel))
	if err := os.MkdirAll(filepath.Dir(artAAbs), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artAAbs, []byte("GET /secret HTTP/1.1\nHost: a\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"secret_value\":\"target_a_exclusive_proof\"}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Recording finding for target_b using target_a's artifact MUST be rejected
	crossRes, err := srv.handleRecordFinding(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_finding",
			Arguments: map[string]any{
				"target_slug":        "target_b",
				"severity":           "high",
				"title":              "Cross Target Proof Reuse",
				"endpoint":           "GET /secret",
				"description":        "Attempt to reuse target_a proof for target_b",
				"reproduction_steps": "1. Test",
				"artifact_path":      artARel,
				"evidence_quotes":    []any{"target_a_exclusive_proof"},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !crossRes.IsError {
		t.Errorf("expected cross-target artifact reuse to be rejected")
	}

	// 2. Empty-after-sanitization target_slug ("///") in verify_evidence MUST be rejected
	badSlugRes, err := srv.handleVerifyEvidence(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_verify_evidence",
			Arguments: map[string]any{
				"target_slug":   "///",
				"artifact_path": artARel,
				"quotes":        []any{"target_a_exclusive_proof"},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !badSlugRes.IsError {
		t.Errorf("expected invalid empty-sanitized target_slug '///' to be rejected")
	}

	// 3. cybermes_record_coverage MUST immediately update SUMMARY.md
	covRes, err := srv.handleRecordCoverage(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_coverage",
			Arguments: map[string]any{
				"target_slug": "auto_sum_target",
				"vuln_class":  "ssrf",
				"endpoint":    "/api/fetch",
				"status":      "tested_clean",
			},
		},
	})
	if err != nil || covRes.IsError {
		t.Fatalf("record_coverage failed: err=%v res=%v", err, covRes)
	}
	sumPath := filepath.Join(tmpDir, "reports", "auto_sum_target", "SUMMARY.md")
	sumBytes, err := os.ReadFile(sumPath)
	if err != nil {
		t.Fatalf("expected SUMMARY.md to be generated by cybermes_record_coverage: %v", err)
	}
	if !strings.Contains(string(sumBytes), "/api/fetch") {
		t.Errorf("SUMMARY.md missing recorded coverage entry")
	}
}

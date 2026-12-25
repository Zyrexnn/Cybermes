package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"cybermes/pkg/report"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestListFindings_StrictlyReadOnly_F17(t *testing.T) {
	root := t.TempDir()
	findingsDir := filepath.Join(root, "reports", "ro_acme", "findings")
	if err := os.MkdirAll(findingsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(findingsDir, "low_ro.md"), []byte("---\ntitle: \"ReadOnly Test\"\nseverity: LOW\n---\n- **Endpoint**: `GET /ro`\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := srv.handleListFindings(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "cybermes_list_findings",
			Arguments: map[string]any{"target_slug": "ro_acme", "format": "json"},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleListFindings failed: err=%v res=%v", err, res)
	}

	// Must NOT have written SUMMARY.md, metadata.json, or report.html
	for _, f := range []string{"SUMMARY.md", "metadata.json", "report.html"} {
		if _, err := os.Stat(filepath.Join(root, "reports", "ro_acme", f)); !os.IsNotExist(err) {
			t.Errorf("F-17 regression: cybermes_list_findings wrote %s despite ReadOnlyHint=true", f)
		}
	}
}

func TestCoverageFrontierAndRetestFinding_R11(t *testing.T) {
	var patched atomic.Bool
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if patched.Load() {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"owner":"victim_secret_email@acme.local"}`))
	}))
	defer mockSrv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	slug := "retest_acme"

	// Capture initial proof via cybermes_http_request
	capRes, err := srv.handleHTTPRequest(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_http_request",
			Arguments: map[string]any{
				"url":         mockSrv.URL + "/api/invoices/42",
				"target_slug": slug,
				"format":      "json",
			},
		},
	})
	if err != nil || capRes.IsError {
		t.Fatalf("capture failed: err=%v res=%v", err, capRes)
	}
	capTxt, _ := mcp.AsTextContent(capRes.Content[0])
	var capOut httpRequestResponse
	if err := json.Unmarshal([]byte(capTxt.Text), &capOut); err != nil {
		t.Fatal(err)
	}
	// Verify untrusted target content envelope (F-10)
	if !capOut.UntrustedTargetContent || capOut.ContentSecurityNote == "" {
		t.Errorf("F-10 regression: http_request missing untrusted_target_content envelope: %+v", capOut)
	}

	// Record finding
	recRes, err := srv.handleRecordFinding(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_record_finding",
			Arguments: map[string]any{
				"target_slug":        slug,
				"severity":           "high",
				"title":              "IDOR Invoice Leak",
				"vuln_class":         "idor",
				"endpoint":           "GET " + mockSrv.URL + "/api/invoices/42",
				"description":        "Cross-tenant invoice exposure.",
				"reproduction_steps": "1. GET /api/invoices/42",
				"artifact_path":      capOut.SavedPath,
				"evidence_quotes":    []any{`"owner":"victim_secret_email@acme.local"`},
			},
		},
	})
	if err != nil || recRes.IsError {
		t.Fatalf("record_finding failed: err=%v res=%v", err, recRes)
	}

	// 1. Retest while still vulnerable
	rt1, err := srv.handleRetestFinding(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_retest_finding",
			Arguments: map[string]any{
				"target_slug":     slug,
				"finding_file":    "high_idor_invoice_leak.md",
				"expected_quotes": []any{`"owner":"victim_secret_email@acme.local"`},
				"format":          "json",
			},
		},
	})
	if err != nil || rt1.IsError {
		t.Fatalf("retest 1 failed: err=%v res=%v", err, rt1)
	}
	rt1Txt, _ := mcp.AsTextContent(rt1.Content[0])
	if !strings.Contains(rt1Txt.Text, `"still_vulnerable"`) {
		t.Errorf("expected still_vulnerable verdict, got: %s", rt1Txt.Text)
	}

	// 2. Patch server -> retest must report "fixed"
	patched.Store(true)
	rt2, err := srv.handleRetestFinding(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_retest_finding",
			Arguments: map[string]any{
				"target_slug":     slug,
				"finding_file":    "high_idor_invoice_leak.md",
				"expected_quotes": []any{`"owner":"victim_secret_email@acme.local"`},
				"format":          "json",
			},
		},
	})
	if err != nil || rt2.IsError {
		t.Fatalf("retest 2 failed: err=%v res=%v", err, rt2)
	}
	rt2Txt, _ := mcp.AsTextContent(rt2.Content[0])
	if !strings.Contains(rt2Txt.Text, `"fixed"`) {
		t.Errorf("expected fixed verdict after patch, got: %s", rt2Txt.Text)
	}

	// 3. Coverage frontier tool
	frRes, err := srv.handleCoverageFrontier(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_coverage_frontier",
			Arguments: map[string]any{
				"target_slug":  slug,
				"endpoints":    []any{"/api/invoices/42"},
				"vuln_classes": []any{"idor", "sqli"},
				"roles":        []any{"user_a"},
			},
		},
	})
	if err != nil || frRes.IsError {
		t.Fatalf("coverage_frontier failed: err=%v res=%v", err, frRes)
	}
	frTxt, _ := mcp.AsTextContent(frRes.Content[0])
	var frontier report.CoverageFrontier
	if err := json.Unmarshal([]byte(frTxt.Text), &frontier); err != nil {
		t.Fatal(err)
	}
	if frontier.TotalCells != 2 || frontier.OpenCount != 2 {
		t.Errorf("expected 2 open frontier cells, got %+v", frontier)
	}
}

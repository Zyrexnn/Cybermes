package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestHTMLTemplate_BlocksXSSLinksAndAddsCSP_F09(t *testing.T) {
	md := "# Test\n\nClick [evil](javascript:alert(1)) or [data](data:text/html,<script>alert(1)</script>) and [safe](https://example.com/docs).\n"
	rendered := string(RenderMarkdownToHTML(md))

	if strings.Contains(strings.ToLower(rendered), `href="javascript:`) {
		t.Errorf("F-09 regression: javascript: URI rendered as link href:\n%s", rendered)
	}
	if strings.Contains(strings.ToLower(rendered), `href="data:`) {
		t.Errorf("F-09 regression: data: URI rendered as link href:\n%s", rendered)
	}
	if !strings.Contains(rendered, `href="https://example.com/docs"`) {
		t.Errorf("expected https:// link to remain clickable:\n%s", rendered)
	}

	targetDir := t.TempDir()
	htmlPath, err := GenerateHTMLDashboard(targetDir, &SummaryData{
		Target:          "csp_test",
		ScanTime:        "2026-12-25 10:00:00",
		SeveritySummary: map[string]int{},
	})
	if err != nil {
		t.Fatalf("GenerateHTMLDashboard failed: %v", err)
	}
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), `http-equiv="Content-Security-Policy"`) {
		t.Errorf("F-09 regression: report.html missing Content-Security-Policy meta tag")
	}
}

func TestDedup_DistinctVulnClassNotMerged_OQ04(t *testing.T) {
	findingsDir := filepath.Join(t.TempDir(), "findings")
	if err := os.MkdirAll(findingsDir, 0755); err != nil {
		t.Fatal(err)
	}
	f1 := "---\ntitle: \"IDOR on GraphQL\"\nseverity: HIGH\nmethod: POST\nvuln_class: idor\n---\n\n- **Endpoint**: `POST /graphql`\n"
	if err := os.WriteFile(filepath.Join(findingsDir, "high_idor_graphql.md"), []byte(f1), 0644); err != nil {
		t.Fatal(err)
	}

	// Same method + endpoint + SAME vuln_class -> duplicate
	dup, err := FindDuplicateByFingerprintWithClass(findingsDir, "POST", "/graphql", "idor")
	if err != nil || dup == "" {
		t.Fatalf("expected duplicate for same vuln_class=idor, got dup=%q err=%v", dup, err)
	}

	// Same method + endpoint + DIFFERENT vuln_class -> NOT duplicate
	dupDiff, err := FindDuplicateByFingerprintWithClass(findingsDir, "POST", "/graphql", "sqli")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dupDiff != "" {
		t.Errorf("OQ-04 regression: different vuln_class 'sqli' falsely merged with 'idor': %s", dupDiff)
	}
}

func TestCoverageFrontierAndReadOnlyList_R11(t *testing.T) {
	targetDir := t.TempDir()
	findingsDir := filepath.Join(targetDir, "findings")
	if err := os.MkdirAll(findingsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(findingsDir, "low_test.md"), []byte("---\r\ntitle: \"CRLF Finding\"\r\nseverity: LOW\r\npoe_level: 1\r\n---\r\n\r\n- **Endpoint**: `GET /health`\r\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// ListFindingsReadOnly MUST NOT create SUMMARY.md or report.html
	findings, err := ListFindingsReadOnly(targetDir)
	if err != nil {
		t.Fatalf("ListFindingsReadOnly failed: %v", err)
	}
	if len(findings) != 1 || findings[0].Title != "CRLF Finding" || findings[0].PoELevel != 1 {
		t.Fatalf("expected 1 parsed CRLF finding, got %+v", findings)
	}
	if _, err := os.Stat(filepath.Join(targetDir, "SUMMARY.md")); !os.IsNotExist(err) {
		t.Errorf("F-17 regression: ListFindingsReadOnly wrote SUMMARY.md")
	}

	// Coverage frontier
	_, err = UpsertCoverage(targetDir, CoverageEntry{
		VulnClass: "idor",
		Endpoint:  "/api/invoices/{id}",
		Role:      "user_a",
		Status:    "tested_clean",
	})
	if err != nil {
		t.Fatal(err)
	}

	frontier, err := ComputeCoverageFrontier(
		targetDir,
		[]string{"/api/invoices/{id}", "/api/users"},
		[]string{"idor", "sqli"},
		[]string{"user_a"},
	)
	if err != nil {
		t.Fatalf("ComputeCoverageFrontier failed: %v", err)
	}
	if frontier.TotalCells != 4 || frontier.CoveredCells != 1 || len(frontier.OpenCells) != 3 || frontier.GateReady {
		t.Errorf("unexpected frontier: %+v", frontier)
	}
}

func TestAtomicWrites_ConcurrentCoverageAndIndex_OQ06(t *testing.T) {
	targetDir := t.TempDir()
	findingsDir := filepath.Join(targetDir, "findings")
	if err := os.MkdirAll(findingsDir, 0755); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			_, err := UpsertCoverage(targetDir, CoverageEntry{
				VulnClass: "idor",
				Endpoint:  fmt.Sprintf("/api/item/%d", id),
				Status:    "tested_clean",
			})
			if err != nil {
				t.Errorf("concurrent UpsertCoverage(%d) failed: %v", id, err)
			}
		}(i)
		go func(id int) {
			defer wg.Done()
			idx := map[string]string{
				FindingFingerprintWithClass("GET", fmt.Sprintf("/api/item/%d", id), "idor"): fmt.Sprintf("high_%d.md", id),
			}
			if err := SaveFindingIndex(findingsDir, idx); err != nil {
				t.Errorf("concurrent SaveFindingIndex(%d) failed: %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	entries, err := LoadCoverage(targetDir)
	if err != nil {
		t.Fatalf("LoadCoverage after concurrent writes failed: %v", err)
	}
	if len(entries) != 16 {
		t.Errorf("expected 16 coverage entries without loss/corruption, got %d", len(entries))
	}
	if _, err := LoadFindingIndex(findingsDir); err != nil {
		t.Fatalf("LoadFindingIndex after concurrent writes failed: %v", err)
	}
}

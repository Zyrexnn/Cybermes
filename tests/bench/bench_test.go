package bench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cybermes/pkg/crawl"
	"cybermes/pkg/probe"
	"cybermes/pkg/provenance"
	"cybermes/pkg/verify"
)

// startMockTarget mirrors examples/mock_vulnerable_app.py in-process via httptest
// unless CYBERMES_BENCH_URL is set to an already-running local mock_vulnerable_app.py instance.
func startMockTarget(tb testing.TB) (string, func()) {
	tb.Helper()
	if ext := strings.TrimSpace(os.Getenv("CYBERMES_BENCH_URL")); ext != "" {
		return strings.TrimRight(ext, "/"), func() {}
	}

	docs := map[string]map[string]string{
		"101": {
			"id":      "101",
			"owner":   "researcher_user_a",
			"title":   "User A Public Notes",
			"content": "Public draft",
		},
		"102": {
			"id":      "102",
			"owner":   "researcher_user_b",
			"title":   "User B Confidential Report",
			"content": "CONFIDENTIAL_FINANCIAL_DATA_FLAG{IDOR_VALIDATED_SUCCESSFULLY}",
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"Not Found"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"service":   "Cybermes Mock Target API",
			"version":   "1.0.0",
			"status":    "healthy",
			"endpoints": []string{"/api/health", "/api/documents/101", "/api/documents/102", "/search?q=test"},
		})
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/api/documents/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/documents/")
		doc, ok := docs[id]
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"Document not found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<html><body><h1>Search Results for: %s</h1></body></html>", q)
	})

	srv := httptest.NewServer(mux)
	return srv.URL, srv.Close
}

func TestBenchmarkPipeline_MockVulnerableTarget(t *testing.T) {
	baseURL, cleanup := startMockTarget(t)
	defer cleanup()

	workDir := t.TempDir()
	reconDir := filepath.Join(workDir, "recon", "bench_target")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Endpoint Discovery (Crawl)
	crawlStart := time.Now()
	crawlRes, err := crawl.CrawlTarget(ctx, crawl.CrawlOptions{
		TargetURL:    baseURL + "/",
		Depth:        2,
		MaxEndpoints: 25,
		Timeout:      5 * time.Second,
		OutputDir:    reconDir,
		PreferKatana: false,
	})
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	crawlElapsed := time.Since(crawlStart)
	if crawlRes.TotalEndpointsFound < 2 {
		t.Fatalf("expected >= 2 discovered endpoints, got %d", crawlRes.TotalEndpointsFound)
	}

	// 2. Active Raw Probes (Baseline 101 vs Exploit 102)
	probeStart := time.Now()
	baseProbe, err := probe.ProbeTarget(ctx, probe.ProbeOptions{
		TargetURL:   baseURL + "/api/documents/101",
		Timeout:     5 * time.Second,
		PreferHttpx: false,
		SaveRaw:     true,
		RawDir:      reconDir,
	})
	if err != nil || baseProbe.RawPath == "" {
		t.Fatalf("baseline probe failed: err=%v raw=%q", err, baseProbe.RawPath)
	}
	exploitProbe, err := probe.ProbeTarget(ctx, probe.ProbeOptions{
		TargetURL:   baseURL + "/api/documents/102",
		Timeout:     5 * time.Second,
		PreferHttpx: false,
		SaveRaw:     true,
		RawDir:      reconDir,
	})
	if err != nil || exploitProbe.RawPath == "" {
		t.Fatalf("exploit probe failed: err=%v raw=%q", err, exploitProbe.RawPath)
	}
	probeElapsed := time.Since(probeStart)

	baseRel, err := filepath.Rel(workDir, baseProbe.RawPath)
	if err != nil {
		t.Fatal(err)
	}
	exploitRel, err := filepath.Rel(workDir, exploitProbe.RawPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := provenance.WriteManifest(workDir, filepath.ToSlash(baseRel), provenance.Manifest{
		Tool:       "cybermes_http_probe",
		TargetSlug: "bench_target",
		TargetURL:  baseURL + "/api/documents/101",
		ElapsedMs:  baseProbe.ResponseTimeMs,
	}); err != nil {
		t.Fatal(err)
	}
	if err := provenance.WriteManifest(workDir, filepath.ToSlash(exploitRel), provenance.Manifest{
		Tool:       "cybermes_http_probe",
		TargetSlug: "bench_target",
		TargetURL:  baseURL + "/api/documents/102",
		ElapsedMs:  exploitProbe.ResponseTimeMs,
	}); err != nil {
		t.Fatal(err)
	}
	exploitBytes, err := os.ReadFile(exploitProbe.RawPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(exploitBytes)
	exploitSHA := hex.EncodeToString(sum[:])

	// 3. Proof-of-Exploitation (PoE) Verification Accuracy Checks
	verifyStart := time.Now()
	tpRes, err := verify.VerifyArtifact(workDir, verify.EvidenceRequest{
		ArtifactPath:     filepath.ToSlash(exploitRel),
		ExpectedSHA256:   exploitSHA,
		Quotes:           []string{"CONFIDENTIAL_FINANCIAL_DATA_FLAG{IDOR_VALIDATED_SUCCESSFULLY}"},
		BaselineArtifact: filepath.ToSlash(baseRel),
		ProbeArtifact:    filepath.ToSlash(exploitRel),
		TargetSlug:       "bench_target",
	})
	if err != nil {
		t.Fatalf("true-positive verify failed: %v", err)
	}
	if !tpRes.Verified || tpRes.PoELevel != 4 {
		t.Fatalf("expected PoE=4 verified true positive, got %+v", tpRes)
	}

	// False-positive rejection checks (generic quote & tampered hash)
	fpGeneric, err := verify.VerifyArtifact(workDir, verify.EvidenceRequest{
		ArtifactPath:   filepath.ToSlash(exploitRel),
		ExpectedSHA256: exploitSHA,
		Quotes:         []string{"HTTP 200"},
	})
	if err != nil || fpGeneric.Verified || fpGeneric.PoELevel >= 2 {
		t.Fatalf("expected generic quote rejection, got %+v err=%v", fpGeneric, err)
	}

	fpTampered, err := verify.VerifyArtifact(workDir, verify.EvidenceRequest{
		ArtifactPath:   filepath.ToSlash(exploitRel),
		ExpectedSHA256: strings.Repeat("0", 64),
		Quotes:         []string{"CONFIDENTIAL_FINANCIAL_DATA_FLAG{IDOR_VALIDATED_SUCCESSFULLY}"},
	})
	if err != nil || fpTampered.Verified || fpTampered.PoELevel != 0 {
		t.Fatalf("expected hash mismatch rejection, got %+v err=%v", fpTampered, err)
	}
	verifyElapsed := time.Since(verifyStart)

	t.Logf("BENCH_METRICS endpoints_found=%d crawl_ms=%d probe_ms=%d verify_ms=%d tp_poe=%d fp_rejected=2/2",
		crawlRes.TotalEndpointsFound,
		crawlElapsed.Milliseconds(),
		probeElapsed.Milliseconds(),
		verifyElapsed.Milliseconds(),
		tpRes.PoELevel,
	)
}

func BenchmarkVerifyArtifact(b *testing.B) {
	workDir := b.TempDir()
	baseRel := "recon/bench/http_base.txt"
	baseAbs := filepath.Join(workDir, filepath.FromSlash(baseRel))
	artRel := "recon/bench/http_1.txt"
	artAbs := filepath.Join(workDir, filepath.FromSlash(artRel))
	if err := os.MkdirAll(filepath.Dir(artAbs), 0755); err != nil {
		b.Fatal(err)
	}
	basePayload := "GET /api/documents/101 HTTP/1.1\nHost: 127.0.0.1\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"content\":\"Public draft\"}\n"
	payload := "GET /api/documents/102 HTTP/1.1\nHost: 127.0.0.1\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"content\":\"CONFIDENTIAL_FINANCIAL_DATA_FLAG{IDOR_VALIDATED_SUCCESSFULLY}\"}\n"
	if err := os.WriteFile(baseAbs, []byte(basePayload), 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(artAbs, []byte(payload), 0600); err != nil {
		b.Fatal(err)
	}
	if err := provenance.WriteManifest(workDir, baseRel, provenance.Manifest{Tool: "cybermes_http_probe", TargetSlug: "bench", TargetURL: "http://127.0.0.1/api/documents/101", ElapsedMs: 10}); err != nil {
		b.Fatal(err)
	}
	if err := provenance.WriteManifest(workDir, artRel, provenance.Manifest{Tool: "cybermes_http_probe", TargetSlug: "bench", TargetURL: "http://127.0.0.1/api/documents/102", ElapsedMs: 12}); err != nil {
		b.Fatal(err)
	}
	sum := sha256.Sum256([]byte(payload))
	sha := hex.EncodeToString(sum[:])

	req := verify.EvidenceRequest{
		ArtifactPath:     artRel,
		ExpectedSHA256:   sha,
		Quotes:           []string{"CONFIDENTIAL_FINANCIAL_DATA_FLAG{IDOR_VALIDATED_SUCCESSFULLY}"},
		BaselineArtifact: baseRel,
		ProbeArtifact:    artRel,
		TargetSlug:       "bench",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := verify.VerifyArtifact(workDir, req)
		if err != nil || !res.Verified || res.PoELevel != 4 {
			b.Fatalf("unexpected verify result: %+v err=%v", res, err)
		}
	}
}

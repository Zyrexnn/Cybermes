package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"cybermes/pkg/provenance"
)

func writeArtifact(t *testing.T, baseDir, relPath, content string) string {
	t.Helper()
	full := filepath.Join(baseDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func writeSignedArtifact(t *testing.T, baseDir, relPath, slug, targetURL, content string, elapsedMs int64) string {
	t.Helper()
	hash := writeArtifact(t, baseDir, relPath, content)
	if err := provenance.WriteManifest(baseDir, relPath, provenance.Manifest{
		Tool:       "cybermes_http_request",
		TargetSlug: slug,
		TargetURL:  targetURL,
		ElapsedMs:  elapsedMs,
	}); err != nil {
		t.Fatalf("WriteManifest(%s) failed: %v", relPath, err)
	}
	return hash
}

func TestVerifyArtifact_ValidRawHTTPRaisesPoE3AndServerDifferentialPoE4(t *testing.T) {
	baseDir := t.TempDir()
	baseHTTP := "GET /api/users/41 HTTP/1.1\nHost: example.com\nAuthorization: [REDACTED:USER_A]\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":41,\"email\":\"self@example.com\",\"role\":\"user\"}\n"
	exploitHTTP := "GET /api/users/42 HTTP/1.1\nHost: example.com\nAuthorization: [REDACTED:USER_A]\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":42,\"email\":\"victim@example.com\",\"role\":\"admin\"}\n"
	sameHTTP := "GET /api/users/42 HTTP/1.1\nHost: example.com\nAuthorization: [REDACTED:USER_A]\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":42,\"email\":\"victim@example.com\",\"role\":\"admin\"}\n"

	_ = writeSignedArtifact(t, baseDir, "recon/example_com/http_base.txt", "example_com", "https://example.com/api/users/41", baseHTTP, 50)
	hash := writeSignedArtifact(t, baseDir, "recon/example_com/http_1.txt", "example_com", "https://example.com/api/users/42", exploitHTTP, 55)
	_ = writeSignedArtifact(t, baseDir, "recon/example_com/http_same.txt", "example_com", "https://example.com/api/users/42", sameHTTP, 60)

	// Level 3: all quotes match + hash match + provenance + raw HTTP request/response
	res, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:   "recon/example_com/http_1.txt",
		ExpectedSHA256: hash,
		Quotes:         []string{`"email":"victim@example.com"`, `"role":"admin"`},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Verified || res.PoELevel != 3 || res.Status != "verified" {
		t.Errorf("expected Verified=true PoE=3 status=verified, got %+v", res)
	}
	if res.ArtifactSHA256 != hash {
		t.Errorf("expected sha256 %s, got %s", hash, res.ArtifactSHA256)
	}

	// Identical baseline vs probe must stay PoE <= 3 (not PoE 4)
	resIdem, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:     "recon/example_com/http_1.txt",
		ExpectedSHA256:   hash,
		Quotes:           []string{`"email":"victim@example.com"`},
		BaselineArtifact: "recon/example_com/http_same.txt",
		ProbeArtifact:    "recon/example_com/http_1.txt",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resIdem.Verified || resIdem.PoELevel != 3 || resIdem.Status != "verified" {
		t.Errorf("identical baseline+probe must NOT raise PoE 4, got %+v", resIdem)
	}

	// Level 4: server-computed differential between baseline and probe
	res4, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:     "recon/example_com/http_1.txt",
		ExpectedSHA256:   hash,
		Quotes:           []string{`"email":"victim@example.com"`},
		BaselineArtifact: "recon/example_com/http_base.txt",
		ProbeArtifact:    "recon/example_com/http_1.txt",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res4.Verified || res4.PoELevel != 4 || res4.Status != "verified_differential" || res4.Compare == nil || res4.Compare.Verdict != "differential:content" {
		t.Errorf("expected Verified=true PoE=4 status=verified_differential with differential:content, got %+v", res4)
	}
}

func TestVerifyArtifact_SHA256MismatchRejected(t *testing.T) {
	baseDir := t.TempDir()
	rawHTTP := "GET /api/secret HTTP/1.1\nHost: example.com\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"secret\":\"leaked-value-123\"}\n"
	_ = writeSignedArtifact(t, baseDir, "recon/example_com/http_2.txt", "example_com", "https://example.com/api/secret", rawHTTP, 20)

	res, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:   "recon/example_com/http_2.txt",
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		Quotes:         []string{`"secret":"leaked-value-123"`},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Verified || res.PoELevel != 0 {
		t.Errorf("expected Verified=false PoE=0 on hash mismatch, got %+v", res)
	}
}

func TestVerifyArtifact_RejectsGenericAndShortQuotes(t *testing.T) {
	baseDir := t.TempDir()
	rawHTTP := "GET / HTTP/1.1\nHost: example.com\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\nHTTP 200 not found ok\n"
	hash := writeSignedArtifact(t, baseDir, "recon/example_com/http_3.txt", "example_com", "https://example.com/", rawHTTP, 20)

	res, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:   "recon/example_com/http_3.txt",
		ExpectedSHA256: hash,
		Quotes:         []string{"HTTP 200", "ok", "not found"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Verified || res.PoELevel >= 2 {
		t.Errorf("generic/short quotes must NOT verify or raise PoE >= 2, got %+v", res)
	}
}

func TestVerifyArtifact_PartialQuotesGivePoE2(t *testing.T) {
	baseDir := t.TempDir()
	rawHTTP := "GET /api/data HTTP/1.1\nHost: example.com\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"account_balance\":99999}\n"
	_ = writeSignedArtifact(t, baseDir, "recon/example_com/http_4.txt", "example_com", "https://example.com/api/data", rawHTTP, 20)

	res, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath: "recon/example_com/http_4.txt",
		Quotes:       []string{`"account_balance":99999`, `"nonexistent_field":"abc"`},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Verified || res.PoELevel != 2 || res.Status != "partially_verified" {
		t.Errorf("expected Verified=true PoE=2 partially_verified, got %+v", res)
	}
}

func TestVerifyArtifact_RejectsTraversalAndSymlinkEscape(t *testing.T) {
	baseDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("sensitive-secret-value-xyz"), 0644); err != nil {
		t.Fatal(err)
	}

	reconDir := filepath.Join(baseDir, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(reconDir, "escape.txt")
	if err := os.Symlink(outsideFile, symPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	for _, badPath := range []string{"../../etc/passwd", "scope.yaml", "recon/acme/escape.txt", "/etc/hosts"} {
		_, err := VerifyArtifact(baseDir, EvidenceRequest{
			ArtifactPath: badPath,
			Quotes:       []string{"sensitive-secret-value-xyz"},
		})
		if err == nil {
			t.Errorf("expected error for unsafe path %q, got nil", badPath)
		}
	}
}

func TestVerifyArtifact_RequestTextCannotForgeResponseEvidence(t *testing.T) {
	baseDir := t.TempDir()
	rawHTTP := "POST /api/admin HTTP/1.1\nHost: acme.local\nX-Test: forged_admin_secret_claim\n\n{\"claim\":\"forged_admin_secret_claim\"}\n\n--- RESPONSE ---\nHTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{\"error\":\"access denied\"}\n"
	hash := writeSignedArtifact(t, baseDir, "recon/acme/http_403.txt", "acme", "https://acme.local/api/admin", rawHTTP, 20)

	res, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:   "recon/acme/http_403.txt",
		ExpectedSHA256: hash,
		Quotes:         []string{"forged_admin_secret_claim"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Verified || res.PoELevel >= 2 {
		t.Errorf("quote present ONLY in HTTP request section must NOT verify or raise PoE >= 2: %+v", res)
	}
}

func TestVerifyArtifact_RejectsForgedReconNotes_F01(t *testing.T) {
	baseDir := t.TempDir()
	forged := "GET /api/admin HTTP/1.1\nHost: victim.com\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"admin_secret\":\"forged-value-12345\"}\n"
	hash := writeArtifact(t, baseDir, "reports/victim_com/evidence/recon_notes.md", forged)

	res, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:   "reports/victim_com/evidence/recon_notes.md",
		ExpectedSHA256: hash,
		Quotes:         []string{`"admin_secret":"forged-value-12345"`},
	})
	if err == nil && res != nil && (res.Verified || res.PoELevel >= 2) {
		t.Fatalf("F-01 regression: forged recon_notes.md must NEVER verify or reach PoE >= 2, got %+v", res)
	}
	if err == nil {
		t.Fatalf("expected error rejecting reports/ path, got nil")
	}
}

func TestVerifyArtifact_LegacyWithoutManifestIsUnverifiedPoE1(t *testing.T) {
	baseDir := t.TempDir()
	rawHTTP := "GET /api/legacy HTTP/1.1\nHost: example.com\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"legacy_field\":\"unverified-legacy-data\"}\n"
	hash := writeArtifact(t, baseDir, "recon/example_com/legacy_http.txt", rawHTTP)

	res, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:   "recon/example_com/legacy_http.txt",
		ExpectedSHA256: hash,
		Quotes:         []string{`"legacy_field":"unverified-legacy-data"`},
	})
	if err != nil {
		t.Fatalf("legacy artifact without manifest should return unverified result, not hard error: %v", err)
	}
	if res.Verified || res.PoELevel > 1 || res.Status != "unverified" {
		t.Fatalf("expected Verified=false PoE<=1 status=unverified for missing manifest, got %+v", res)
	}
}

func TestCompareArtifacts_ServerTimingAndCrossTargetIsolation(t *testing.T) {
	baseDir := t.TempDir()
	sameResp := "GET /api/slow HTTP/1.1\nHost: acme.local\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nDate: Mon, 01 Jan 2025 00:00:01 GMT\n\n{\"ok\":true}\n"

	writeSignedArtifact(t, baseDir, "recon/acme/base.txt", "acme", "https://acme.local/api/slow", sameResp, 100)
	writeSignedArtifact(t, baseDir, "recon/acme/slow.txt", "acme", "https://acme.local/api/slow", sameResp, 2200)
	writeSignedArtifact(t, baseDir, "recon/other/probe.txt", "other", "https://other.local/api/slow", sameResp, 2200)

	// Server-derived timing differential from manifest ElapsedMs
	cmpRes, err := CompareArtifacts(baseDir, "recon/acme/base.txt", "recon/acme/slow.txt", CompareOptions{
		TargetSlug:        "acme",
		TimingThresholdMs: 1500,
	})
	if err != nil {
		t.Fatalf("CompareArtifacts failed: %v", err)
	}
	if cmpRes.Verdict != "differential:timing" || cmpRes.TimingDeltaMs != 2100 || cmpRes.VerdictSHA256 == "" {
		t.Errorf("expected differential:timing delta=2100 with VerdictSHA256, got %+v", cmpRes)
	}

	// Cross-target compare must be rejected (F-16)
	if _, err := CompareArtifacts(baseDir, "recon/acme/base.txt", "recon/other/probe.txt"); err == nil {
		t.Errorf("expected cross-target CompareArtifacts to fail")
	}
}

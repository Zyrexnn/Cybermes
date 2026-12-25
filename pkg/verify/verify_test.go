package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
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

func TestVerifyArtifact_ValidRawHTTPRaisesPoE3And4(t *testing.T) {
	baseDir := t.TempDir()
	rawHTTP := "GET /api/users/42 HTTP/1.1\nHost: example.com\nAuthorization: [REDACTED:USER_A]\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":42,\"email\":\"victim@example.com\",\"role\":\"admin\"}\n"
	hash := writeArtifact(t, baseDir, "recon/example_com/http_1.txt", rawHTTP)

	// Level 3: all quotes match + hash match + raw HTTP request/response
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

	// Level 4: with differential flag
	res4, err := VerifyArtifact(baseDir, EvidenceRequest{
		ArtifactPath:    "recon/example_com/http_1.txt",
		ExpectedSHA256:  hash,
		Quotes:          []string{`"email":"victim@example.com"`},
		HasDifferential: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res4.Verified || res4.PoELevel != 4 || res4.Status != "verified_differential" {
		t.Errorf("expected Verified=true PoE=4 status=verified_differential, got %+v", res4)
	}
}

func TestVerifyArtifact_SHA256MismatchRejected(t *testing.T) {
	baseDir := t.TempDir()
	rawHTTP := "GET /api/secret HTTP/1.1\nHost: example.com\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"secret\":\"leaked-value-123\"}\n"
	_ = writeArtifact(t, baseDir, "recon/example_com/http_2.txt", rawHTTP)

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
	hash := writeArtifact(t, baseDir, "recon/example_com/http_3.txt", rawHTTP)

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
	_ = writeArtifact(t, baseDir, "recon/example_com/http_4.txt", rawHTTP)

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
	// Client-controlled request contains "forged_admin_secret_claim", while server returned 403 Forbidden.
	rawHTTP := "POST /api/admin HTTP/1.1\nHost: acme.local\nX-Test: forged_admin_secret_claim\n\n{\"claim\":\"forged_admin_secret_claim\"}\n\n--- RESPONSE ---\nHTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{\"error\":\"access denied\"}\n"
	hash := writeArtifact(t, baseDir, "recon/acme/http_403.txt", rawHTTP)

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

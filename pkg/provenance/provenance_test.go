package provenance

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestManifest_RoundTrip(t *testing.T) {
	root := t.TempDir()
	artRel := "recon/example_com/http_1.txt"
	artAbs := filepath.Join(root, filepath.FromSlash(artRel))
	if err := os.MkdirAll(filepath.Dir(artAbs), 0755); err != nil {
		t.Fatal(err)
	}
	payload := "GET /api/me HTTP/1.1\nHost: example.com\n\n--- RESPONSE ---\nHTTP/1.1 200 OK\n\n{\"ok\":true}\n"
	if err := os.WriteFile(artAbs, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}

	err := WriteManifest(root, artRel, Manifest{
		Tool:           "cybermes_http_request",
		TargetSlug:     "example_com",
		TargetURL:      "https://example.com/api/me",
		RequestSHA256:  HashBytes([]byte("GET /api/me")),
		ResponseSHA256: HashBytes([]byte(`{"ok":true}`)),
		ElapsedMs:      42,
	})
	if err != nil {
		t.Fatalf("WriteManifest failed: %v", err)
	}

	// Sidecar file must exist with 0600 permissions
	sidecarAbs := filepath.Join(root, filepath.FromSlash(ManifestPath(artRel)))
	fi, err := os.Stat(sidecarAbs)
	if err != nil {
		t.Fatalf("expected sidecar manifest at %s: %v", sidecarAbs, err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("expected sidecar perm 0600, got %o", fi.Mode().Perm())
	}

	// Provenance key must exist with 0600 permissions
	keyFi, err := os.Stat(filepath.Join(root, ".cybermes", "provenance.key"))
	if err != nil {
		t.Fatalf("expected provenance.key: %v", err)
	}
	if keyFi.Mode().Perm() != 0600 {
		t.Errorf("expected key perm 0600, got %o", keyFi.Mode().Perm())
	}

	m, err := VerifyManifest(root, artRel)
	if err != nil {
		t.Fatalf("VerifyManifest failed: %v", err)
	}
	if m.Tool != "cybermes_http_request" || m.TargetSlug != "example_com" || m.ElapsedMs != 42 {
		t.Errorf("unexpected manifest fields: %+v", m)
	}
	if m.ArtifactSHA256 != HashBytes([]byte(payload)) {
		t.Errorf("artifact sha mismatch: got %s", m.ArtifactSHA256)
	}
	if m.Nonce == "" || m.CreatedAt == "" || m.HMAC == "" {
		t.Errorf("expected Nonce, CreatedAt, HMAC to be populated: %+v", m)
	}
}

func TestVerifyManifest_TamperedArtifact(t *testing.T) {
	root := t.TempDir()
	artRel := "recon/example_com/http_2.txt"
	artAbs := filepath.Join(root, filepath.FromSlash(artRel))
	if err := os.MkdirAll(filepath.Dir(artAbs), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artAbs, []byte("original-content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteManifest(root, artRel, Manifest{
		Tool:       "cybermes_http_probe",
		TargetSlug: "example_com",
		TargetURL:  "https://example.com/",
	}); err != nil {
		t.Fatal(err)
	}

	// Modify 1 byte of the artifact
	if err := os.WriteFile(artAbs, []byte("original-contenX"), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := VerifyManifest(root, artRel)
	if err == nil {
		t.Fatalf("expected error for tampered artifact, got nil")
	}
	if !errors.Is(err, ErrArtifactTampered) {
		t.Errorf("expected ErrArtifactTampered, got %v", err)
	}
}

func TestVerifyManifest_MissingManifest(t *testing.T) {
	root := t.TempDir()
	artRel := "recon/example_com/legacy.txt"
	artAbs := filepath.Join(root, filepath.FromSlash(artRel))
	if err := os.MkdirAll(filepath.Dir(artAbs), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artAbs, []byte("legacy artifact without manifest"), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := VerifyManifest(root, artRel)
	if err == nil {
		t.Fatalf("expected error for missing manifest, got nil")
	}
	if !errors.Is(err, ErrManifestMissing) {
		t.Errorf("expected ErrManifestMissing, got %v", err)
	}
}

func TestVerifyManifest_BadHMAC(t *testing.T) {
	root := t.TempDir()
	artRel := "recon/example_com/http_3.txt"
	artAbs := filepath.Join(root, filepath.FromSlash(artRel))
	if err := os.MkdirAll(filepath.Dir(artAbs), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artAbs, []byte("authentic content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteManifest(root, artRel, Manifest{
		Tool:       "cybermes_http_request",
		TargetSlug: "example_com",
		TargetURL:  "https://example.com/test",
	}); err != nil {
		t.Fatal(err)
	}

	// Tamper with sidecar HMAC
	sidecarAbs := filepath.Join(root, filepath.FromSlash(ManifestPath(artRel)))
	raw, err := os.ReadFile(sidecarAbs)
	if err != nil {
		t.Fatal(err)
	}
	// Replace elapsed_ms or flip a byte in hmac
	tampered := make([]byte, len(raw))
	copy(tampered, raw)
	// Replace last hex char of hmac before closing quote
	for i := len(tampered) - 1; i >= 0; i-- {
		if tampered[i] >= '0' && tampered[i] <= '9' {
			if tampered[i] == '0' {
				tampered[i] = '1'
			} else {
				tampered[i] = '0'
			}
			break
		}
	}
	if err := os.WriteFile(sidecarAbs, tampered, 0600); err != nil {
		t.Fatal(err)
	}

	_, err = VerifyManifest(root, artRel)
	if err == nil {
		t.Fatalf("expected error for bad HMAC, got nil")
	}
	if !errors.Is(err, ErrHMACMismatch) {
		t.Errorf("expected ErrHMACMismatch, got %v", err)
	}
}

func TestVerifyManifest_RejectsPathTraversalAndSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outFile := filepath.Join(outside, "escape.txt")
	if err := os.WriteFile(outFile, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	reconDir := filepath.Join(root, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(reconDir, "sym.txt")
	if err := os.Symlink(outFile, sym); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	if err := WriteManifest(root, "../../etc/passwd", Manifest{Tool: "test"}); err == nil {
		t.Errorf("expected traversal write error")
	}
	if err := WriteManifest(root, "recon/acme/sym.txt", Manifest{Tool: "test"}); err == nil {
		t.Errorf("expected symlink escape write error")
	}
	if _, err := VerifyManifest(root, "recon/acme/sym.txt"); err == nil {
		t.Errorf("expected symlink escape verify error")
	}
}

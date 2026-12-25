package mcp

import (
	"archive/zip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func makeTestHS256JWT(headerJSON, payloadJSON, secret string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(h + "." + p))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return h + "." + p + "." + sig
}

func TestExtraTools_JWTInspect_R13(t *testing.T) {
	srv, err := NewServer(Config{RootDir: t.TempDir(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// Weak secret "secret" + expired exp
	tok := makeTestHS256JWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"alice","exp":1000}`, "secret")
	res, err := srv.handleJWTInspect(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_jwt_inspect",
			Arguments: map[string]any{
				"token":              "Bearer " + tok,
				"check_weak_secrets": true,
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleJWTInspect failed: err=%v res=%v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Expired           bool   `json:"expired"`
		WeakSecretMatched bool   `json:"weak_secret_matched"`
		WeakSecret        string `json:"weak_secret"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Expired || !out.WeakSecretMatched || out.WeakSecret != "secret" {
		t.Errorf("expected expired=true weak_secret=secret, got %+v", out)
	}
}

func TestExtraTools_RaceIDORAndVerifyExport_R13(t *testing.T) {
	var raceCount atomic.Int32
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redeem":
			raceCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"redeemed":true}`))
		case "/api/invoices/1":
			// Vulnerable IDOR: returns same invoice to both user_a and user_b
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"invoice":1,"owner":"alice"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	t.Setenv("TEST_IDOR_A", "token-alpha")
	t.Setenv("TEST_IDOR_B", "token-beta")

	root := t.TempDir()
	scopeYAML := `
targets:
  - "127.0.0.1"
testing_accounts:
  - role: "user_a"
    username: "alice"
    token_env: "TEST_IDOR_A"
  - role: "user_b"
    username: "bob"
    token_env: "TEST_IDOR_B"
`
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Race test
	raceRes, err := srv.handleRaceTest(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_race_test",
			Arguments: map[string]any{
				"url":         mockSrv.URL + "/redeem",
				"target_slug": "extra_acme",
				"concurrency": float64(4),
			},
		},
	})
	if err != nil || raceRes.IsError {
		t.Fatalf("handleRaceTest failed: err=%v res=%v", err, raceRes)
	}
	if raceCount.Load() != 4 {
		t.Errorf("expected 4 parallel requests, got %d", raceCount.Load())
	}

	// 2. IDOR Matrix
	idorRes, err := srv.handleIDORMatrix(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_idor_matrix",
			Arguments: map[string]any{
				"target_slug": "extra_acme",
				"urls":        []any{mockSrv.URL + "/api/invoices/1"},
				"profile_a":   "user_a",
				"profile_b":   "user_b",
			},
		},
	})
	if err != nil || idorRes.IsError {
		t.Fatalf("handleIDORMatrix failed: err=%v res=%v", err, idorRes)
	}
	idorTxt, _ := mcp.AsTextContent(idorRes.Content[0])
	if !strings.Contains(idorTxt.Text, `"potential_idor": true`) {
		t.Errorf("expected potential_idor: true for identical 200 across user_a & user_b, got:\n%s", idorTxt.Text)
	}

	// 3. Offline export + verify + tamper detection
	findingsDir := filepath.Join(root, "reports", "extra_acme", "findings")
	if err := os.MkdirAll(findingsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(findingsDir, "low_note.md"), []byte("# Note\n"), 0644); err != nil {
		t.Fatal(err)
	}

	expRes, err := srv.handleVerifyExport(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_verify_export",
			Arguments: map[string]any{
				"action":      "export",
				"target_slug": "extra_acme",
			},
		},
	})
	if err != nil || expRes.IsError {
		t.Fatalf("export failed: err=%v res=%v", err, expRes)
	}
	exportRel := "reports/extra_acme/export_extra_acme.zip"

	verRes, err := srv.handleVerifyExport(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_verify_export",
			Arguments: map[string]any{
				"action":      "verify",
				"export_path": exportRel,
			},
		},
	})
	if err != nil || verRes.IsError {
		t.Fatalf("verify failed: err=%v res=%v", err, verRes)
	}
	verTxt, _ := mcp.AsTextContent(verRes.Content[0])
	if !strings.Contains(verTxt.Text, `"verified": true`) {
		t.Errorf("expected verified: true, got:\n%s", verTxt.Text)
	}

	// Tamper one archived file while preserving MANIFEST.sha256.json and assert verification fails
	absZip := filepath.Join(root, filepath.FromSlash(exportRel))
	tamperedRel := "reports/extra_acme/tampered.zip"
	tamperedZip := filepath.Join(root, filepath.FromSlash(tamperedRel))
	zr, err := zip.OpenReader(absZip)
	if err != nil {
		t.Fatal(err)
	}
	outF, err := os.Create(tamperedZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(outF)
	for _, f := range zr.File {
		rc, _ := f.Open()
		w, _ := zw.Create(f.Name)
		if f.Name == "MANIFEST.sha256.json" {
			buf := make([]byte, f.UncompressedSize64)
			n, _ := rc.Read(buf)
			_, _ = w.Write(buf[:n])
		} else {
			_, _ = w.Write([]byte("tampered-bytes"))
		}
		_ = rc.Close()
	}
	_ = zw.Close()
	_ = outF.Close()
	_ = zr.Close()

	tamperRes, err := srv.handleVerifyExport(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_verify_export",
			Arguments: map[string]any{
				"action":      "verify",
				"export_path": tamperedRel,
			},
		},
	})
	if err != nil || tamperRes.IsError {
		t.Fatalf("tamper verify failed: err=%v res=%v", err, tamperRes)
	}
	tamperTxt, _ := mcp.AsTextContent(tamperRes.Content[0])
	if !strings.Contains(tamperTxt.Text, `"verified": false`) {
		t.Errorf("expected tampered bundle to return verified=false, got:\n%s", tamperTxt.Text)
	}
}

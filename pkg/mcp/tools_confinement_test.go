package mcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestConfinement_ScanSecretsRejectsOutsideAndSymlink_F06(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "creds.txt")
	if err := os.WriteFile(outsideFile, []byte("aws_key = AKIAIOSFODNN7EXAMPLE\n"), 0600); err != nil {
		t.Fatal(err)
	}

	reconDir := filepath.Join(root, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(reconDir, "escape.txt")
	if err := os.Symlink(outsideFile, symFile); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	srv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	cases := []struct {
		name string
		path string
	}{
		{"absolute_outside", outsideFile},
		{"parent_traversal", "../outside/creds.txt"},
		{"symlink_escape", "recon/acme/escape.txt"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := srv.handleScanSecrets(ctx, mcp.CallToolRequest{
				Params: mcp.CallToolParams{
					Name:      "cybermes_scan_secrets",
					Arguments: map[string]any{"path": tc.path},
				},
			})
			if err != nil {
				t.Fatalf("unexpected transport error: %v", err)
			}
			if !res.IsError {
				t.Fatalf("F-06 regression: scan_secrets must reject path %q, got success: %+v", tc.path, res)
			}
		})
	}
}

func TestConfinement_FuzzWordlistRejectsOutsideAndTraversal_F06(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideWL := filepath.Join(outside, "secret_wordlist.txt")
	if err := os.WriteFile(outsideWL, []byte("secret-line-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	for _, badWL := range []string{outsideWL, "../../etc/passwd", "../secret_wordlist.txt"} {
		res, err := srv.handleFuzzEndpoints(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_fuzz_endpoints",
				Arguments: map[string]any{
					"target_url":  "http://127.0.0.1:9",
					"target_slug": "acme",
					"wordlist":    badWL,
					"prefer_ffuf": false,
				},
			},
		})
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("F-06 regression: fuzz wordlist %q must be rejected", badWL)
		}
	}
}

func TestConfinement_NucleiTemplateIDRejectsTraversal_F06(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	for _, badTpl := range []string{"../../evil", "/etc/passwd", "foo/../../../bar.yaml", "bad;id"} {
		res, err := srv.handleNucleiScan(ctx, mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_nuclei_scan",
				Arguments: map[string]any{
					"target_url":  "http://127.0.0.1:9",
					"target_slug": "acme",
					"template_id": badTpl,
				},
			},
		})
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("F-06 regression: nuclei template_id %q must be rejected", badTpl)
		}
	}
}

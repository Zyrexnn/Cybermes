package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestReadArtifact_ValidAndPagination(t *testing.T) {
	tmpDir := t.TempDir()
	reconDir := filepath.Join(tmpDir, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}

	var lines []string
	for i := 1; i <= 25; i++ {
		lines = append(lines, fmt.Sprintf("line-%02d endpoint=/api/v1/item/%d", i, i))
	}
	artifactFile := filepath.Join(reconDir, "fuzz.txt")
	if err := os.WriteFile(artifactFile, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatalf("NewServer error: %v", err)
	}

	// Verify tool registered
	if _, ok := srv.MCPServer().ListTools()["cybermes_read_artifact"]; !ok {
		t.Fatalf("expected cybermes_read_artifact to be registered")
	}

	// Read with offset=10, limit=5
	res, err := srv.handleReadArtifact(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_read_artifact",
			Arguments: map[string]any{
				"path":   "recon/acme/fuzz.txt",
				"offset": float64(10),
				"limit":  float64(5),
				"format": "json",
			},
		},
	})
	if err != nil {
		t.Fatalf("handleReadArtifact error: %v", err)
	}
	if res.IsError {
		text, _ := mcp.AsTextContent(res.Content[0])
		t.Fatalf("unexpected error result: %s", text.Text)
	}

	text, _ := mcp.AsTextContent(res.Content[0])
	var out readArtifactResponse
	if err := json.Unmarshal([]byte(text.Text), &out); err != nil {
		t.Fatalf("failed to unmarshal JSON output: %v (raw: %s)", err, text.Text)
	}

	if out.TotalLines != 25 || out.MatchedLines != 25 || out.Returned != 5 || out.NextOffset != 15 {
		t.Errorf("unexpected pagination metadata: %+v", out)
	}
	if len(out.Lines) != 5 || !strings.HasPrefix(out.Lines[0], "line-11") || !strings.HasPrefix(out.Lines[4], "line-15") {
		t.Errorf("unexpected lines slice: %+v", out.Lines)
	}
}

func TestReadArtifact_GrepFilterAndNoMatch(t *testing.T) {
	tmpDir := t.TempDir()
	reportsDir := filepath.Join(tmpDir, "reports", "acme", "evidence")
	if err := os.MkdirAll(reportsDir, 0755); err != nil {
		t.Fatal(err)
	}
	content := "200 /health\n403 /admin/panel\n200 /api/ADMIN/users\n404 /nope\n"
	if err := os.WriteFile(filepath.Join(reportsDir, "notes.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// Case-insensitive grep
	res, err := srv.handleReadArtifact(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_read_artifact",
			Arguments: map[string]any{
				"path":   "reports/acme/evidence/notes.txt",
				"grep":   "admin",
				"format": "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("unexpected error: %v %v", err, res)
	}
	text, _ := mcp.AsTextContent(res.Content[0])
	var out readArtifactResponse
	if err := json.Unmarshal([]byte(text.Text), &out); err != nil {
		t.Fatal(err)
	}
	if out.TotalLines != 4 || out.MatchedLines != 2 || out.Returned != 2 || out.NextOffset != -1 {
		t.Errorf("unexpected grep metadata: %+v", out)
	}

	// No match
	res2, err := srv.handleReadArtifact(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_read_artifact",
			Arguments: map[string]any{
				"path":   "reports/acme/evidence/notes.txt",
				"grep":   "does-not-exist",
				"format": "json",
			},
		},
	})
	if err != nil || res2.IsError {
		t.Fatalf("unexpected error: %v %v", err, res2)
	}
	text2, _ := mcp.AsTextContent(res2.Content[0])
	var out2 readArtifactResponse
	if err := json.Unmarshal([]byte(text2.Text), &out2); err != nil {
		t.Fatal(err)
	}
	if out2.TotalLines != 4 || out2.MatchedLines != 0 || out2.Returned != 0 || out2.NextOffset != -1 {
		t.Errorf("unexpected no-match metadata: %+v", out2)
	}
}

func TestReadArtifact_RejectsOutsideAndSymlinkEscape(t *testing.T) {
	tmpDir := t.TempDir()
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Root-level file outside recon/ and reports/
	if err := os.WriteFile(filepath.Join(tmpDir, "scope.yaml"), []byte("targets: []\n"), 0644); err != nil {
		t.Fatal(err)
	}

	reconDir := filepath.Join(tmpDir, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(reconDir, "sym.txt")
	if err := os.Symlink(secretFile, symPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	badPaths := []string{
		"../../etc/passwd",
		"scope.yaml",
		"recon/acme/sym.txt",
		"/etc/hosts",
	}
	for _, p := range badPaths {
		res, err := srv.handleReadArtifact(context.Background(), mcp.CallToolRequest{
			Params: mcp.CallToolParams{
				Name: "cybermes_read_artifact",
				Arguments: map[string]any{
					"path": p,
				},
			},
		})
		if err != nil {
			t.Fatalf("unexpected transport error for %s: %v", p, err)
		}
		if !res.IsError {
			t.Errorf("expected path %q to be rejected by cybermes_read_artifact", p)
		}
	}
}

func TestReadArtifact_RejectsNonRegularFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("FIFO not supported on Windows")
	}
	tmpDir := t.TempDir()
	reconDir := filepath.Join(tmpDir, "recon", "acme")
	if err := os.MkdirAll(reconDir, 0755); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(reconDir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
		t.Skipf("mkfifo not supported: %v", err)
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := srv.handleReadArtifact(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_read_artifact",
			Arguments: map[string]any{
				"path": "recon/acme/pipe.fifo",
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected FIFO non-regular file to be rejected")
	}
	text, _ := mcp.AsTextContent(res.Content[0])
	if !strings.Contains(strings.ToLower(text.Text), "regular") {
		t.Errorf("expected error mentioning regular file, got: %s", text.Text)
	}
}

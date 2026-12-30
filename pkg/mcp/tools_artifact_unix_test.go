//go:build !windows

package mcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestReadArtifact_RejectsNonRegularFile(t *testing.T) {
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

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cybermes/pkg/fuzz"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestFuzzNonLossyAndReadArtifact(t *testing.T) {
	// Mock server returning 200 OK for /ep-01 .. /ep-35
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ep-") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("found"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockServer.Close()

	tmpDir := t.TempDir()
	// Write root scope.yaml allowing 127.0.0.1
	if err := os.WriteFile(filepath.Join(tmpDir, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var words []string
	for i := 1; i <= 35; i++ {
		words = append(words, fmt.Sprintf("ep-%02d", i))
	}
	wlFile := filepath.Join(tmpDir, "words.txt")
	if err := os.WriteFile(wlFile, []byte(strings.Join(words, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. Direct library call with MaxResults: 0 must NOT slice at 30
	libRes, err := fuzz.FuzzEndpoints(context.Background(), fuzz.FuzzOptions{
		TargetURL:    mockServer.URL,
		WordlistPath: wlFile,
		StatusCodes:  []int{200},
		RateLimit:    25,
		Timeout:      10 * time.Second,
		PreferFfuf:   false,
		MaxResults:   0,
	})
	if err != nil {
		t.Fatalf("FuzzEndpoints error: %v", err)
	}
	if len(libRes.Matches) != 35 || libRes.TotalMatched != 35 {
		t.Fatalf("expected 35 unlimited matches from library, got len=%d total=%d", len(libRes.Matches), libRes.TotalMatched)
	}

	// 2. MCP handler saves all 35 to recon/<slug>/fuzz.txt, shows top 30, returns saved_path
	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.handleFuzzEndpoints(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_fuzz_endpoints",
			Arguments: map[string]any{
				"target_url":      mockServer.URL,
				"target_slug":     "fuzz_acme",
				"wordlist":        wlFile,
				"status_codes":    "200",
				"rate_limit":      float64(25),
				"timeout_seconds": float64(10),
				"prefer_ffuf":     false,
				"format":          "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleFuzzEndpoints failed: err=%v res=%v", err, res)
	}

	text, _ := mcp.AsTextContent(res.Content[0])
	var parsed struct {
		TotalMatched int              `json:"total_matched"`
		Shown        int              `json:"shown"`
		SavedPath    string           `json:"saved_path"`
		Matches      []fuzz.FuzzMatch `json:"matches"`
	}
	if err := json.Unmarshal([]byte(text.Text), &parsed); err != nil {
		t.Fatalf("failed to parse fuzz JSON: %v", err)
	}
	if parsed.TotalMatched != 35 || parsed.Shown != 30 || len(parsed.Matches) != 30 {
		t.Errorf("expected total_matched=35 shown=30 len=30, got total=%d shown=%d len=%d", parsed.TotalMatched, parsed.Shown, len(parsed.Matches))
	}
	if parsed.SavedPath != "recon/fuzz_acme/fuzz.txt" {
		t.Errorf("expected saved_path='recon/fuzz_acme/fuzz.txt', got %q", parsed.SavedPath)
	}

	// 3. cybermes_read_artifact recovers items 31..35
	readRes, err := srv.handleReadArtifact(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_read_artifact",
			Arguments: map[string]any{
				"path":   parsed.SavedPath,
				"offset": float64(30),
				"limit":  float64(10),
				"format": "json",
			},
		},
	})
	if err != nil || readRes.IsError {
		t.Fatalf("handleReadArtifact failed: err=%v res=%v", err, readRes)
	}
	readText, _ := mcp.AsTextContent(readRes.Content[0])
	var art readArtifactResponse
	if err := json.Unmarshal([]byte(readText.Text), &art); err != nil {
		t.Fatal(err)
	}
	if art.TotalLines != 35 || art.Returned != 5 || art.NextOffset != -1 {
		t.Errorf("expected 5 remaining lines from 35 total, got %+v", art)
	}
}

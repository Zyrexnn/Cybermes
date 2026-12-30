package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"cybermes/pkg/provenance"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestParamDiscover_FindsHiddenParamAndSavesProvenancedArtifact(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("debug") != "" {
			_, _ = w.Write([]byte("debug console: admin=true"))
			return
		}
		_, _ = w.Write([]byte("landing page"))
	}))
	defer srv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := s.handleParamDiscover(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_param_discover",
			Arguments: map[string]any{
				"target_url":  srv.URL + "/search?q=term",
				"target_slug": "param_acme",
				"params":      []any{"debug", "nope"},
				"format":      "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleParamDiscover failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		TotalProbed int `json:"total_probed"`
		Found       []struct {
			Param string `json:"param"`
		} `json:"found"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if len(out.Found) != 1 || out.Found[0].Param != "debug" {
		t.Errorf("expected only 'debug', got %+v", out.Found)
	}
	if out.SavedPath == "" {
		t.Fatal("expected saved_path to be set")
	}
	if _, err := provenance.VerifyManifest(root, out.SavedPath); err != nil {
		t.Errorf("artifact must carry a verifiable provenance manifest: %v", err)
	}
}

func TestParamDiscover_ScopeGuardBlocksOutOfScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleParamDiscover(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_param_discover",
			Arguments: map[string]any{
				"target_url":  "http://example.com/search",
				"target_slug": "param_acme",
				"params":      []any{"debug"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope target to be rejected, got %+v", res)
	}
}

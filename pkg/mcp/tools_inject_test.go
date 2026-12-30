package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

// vulnerableSSTIServer evaluates {{a*b}} in the q parameter, like a template engine would.
func vulnerableSSTIServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := r.URL.Query().Get("q")
		if strings.HasPrefix(value, "{{") && strings.HasSuffix(value, "}}") {
			inner := strings.TrimSuffix(strings.TrimPrefix(value, "{{"), "}}")
			parts := strings.SplitN(inner, "*", 2)
			if len(parts) == 2 {
				a, err1 := strconv.Atoi(parts[0])
				b, err2 := strconv.Atoi(parts[1])
				if err1 == nil && err2 == nil {
					_, _ = w.Write([]byte("result: " + strconv.Itoa(a*b)))
					return
				}
			}
		}
		_, _ = w.Write([]byte("search page"))
	}))
}

func TestInjectionProbe_ConfirmsSSTIAndSavesArtifact(t *testing.T) {
	srv := vulnerableSSTIServer()
	defer srv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	res, err := s.handleInjectionProbe(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_injection_probe",
			Arguments: map[string]any{
				"target_slug": "inj_acme",
				"url":         srv.URL + "/search",
				"param":       "q",
				"kind":        "ssti",
				"format":      "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("handleInjectionProbe failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Kind      string `json:"kind"`
		Confirmed bool   `json:"confirmed"`
		Findings  []struct {
			Strength string `json:"strength"`
			Evidence string `json:"evidence"`
		} `json:"findings"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if !out.Confirmed || len(out.Findings) == 0 || out.Findings[0].Strength != "strong" {
		t.Fatalf("expected strong SSTI confirmation, got %+v", out)
	}
	if out.SavedPath == "" || !strings.Contains(out.SavedPath, "recon/inj_acme/") {
		t.Errorf("expected artifact under recon/inj_acme, got %q", out.SavedPath)
	}
}

func TestInjectionProbe_ReflectingServerIsNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("echo: " + r.URL.Query().Get("q")))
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
	res, err := s.handleInjectionProbe(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_injection_probe",
			Arguments: map[string]any{
				"target_slug": "inj_acme",
				"url":         srv.URL + "/search",
				"param":       "q",
				"kind":        "ssti",
				"format":      "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("unexpected failure: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	if strings.Contains(txt.Text, `"confirmed": true`) {
		t.Errorf("payload reflection must not confirm SSTI, got:\n%s", txt.Text)
	}
}

func TestInjectionProbe_ScopeGuardBlocksOutOfScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleInjectionProbe(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_injection_probe",
			Arguments: map[string]any{
				"target_slug": "inj_acme",
				"url":         "http://evil.example.com/search",
				"param":       "q",
				"kind":        "ssti",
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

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

	"github.com/mark3labs/mcp-go/mcp"
)

func graphqlAuditServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		query := body.Query
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(query, "__typename") && strings.Count(query, ":__typename") > 10:
			// Unlimited aliases: answer them all
			var sb strings.Builder
			sb.WriteString(`{"data":{`)
			for i := 0; i < strings.Count(query, ":__typename"); i++ {
				if i > 0 {
					sb.WriteString(",")
				}
				sb.WriteString(fmt.Sprintf(`"a%d":"Query"`, i))
			}
			sb.WriteString(`}}`)
			_, _ = w.Write([]byte(sb.String()))
		case strings.Contains(query, "a1b2c3d4"):
			// Depth not limited: parse fully, fail on the unknown field
			_, _ = w.Write([]byte(`{"errors":[{"message":"Cannot query field \"a1b2c3d4\" on type \"Query\""}]}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}`))
		}
	}))
}

func TestGraphQLAudit_ConfirmsAliasAndDepthAndSavesArtifact(t *testing.T) {
	srv := graphqlAuditServer()
	defer srv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleGraphQLAudit(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_graphql_audit",
		Arguments: map[string]any{
			"target_slug": "gql_acme",
			"url":         srv.URL + "/graphql",
			"format":      "json",
			"alias_count": float64(25),
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("handleGraphQLAudit failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Alias struct {
			Confirmed bool `json:"confirmed"`
		} `json:"alias_batching"`
		Depth struct {
			Confirmed bool `json:"confirmed"`
		} `json:"depth_limit"`
		SavedPath string `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if !out.Alias.Confirmed {
		t.Errorf("expected alias batching confirmed, got %+v", out)
	}
	if !out.Depth.Confirmed {
		t.Errorf("expected depth probe confirmed, got %+v", out)
	}
	if out.SavedPath == "" || !strings.Contains(out.SavedPath, "recon/gql_acme/") {
		t.Errorf("expected artifact under recon/gql_acme, got %q", out.SavedPath)
	}
}

func TestGraphQLAudit_ScopeGuardBlocksOutOfScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleGraphQLAudit(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_graphql_audit",
		Arguments: map[string]any{
			"target_slug": "gql_acme",
			"url":         "http://evil.example.com/graphql",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope target to be rejected, got %+v", res)
	}
}

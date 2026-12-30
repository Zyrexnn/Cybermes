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

func TestIngestAPI_OpenAPIFileAndGraphQLRemote_R10(t *testing.T) {
	gqlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","fields":[{"name":"invoices","args":[{"name":"limit"}]}]}]}}}`))
	}))
	defer gqlSrv.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"127.0.0.1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	spec := "openapi: 3.0.0\ninfo:\n  title: Test\n  version: '1.0'\npaths:\n  /api/orders:\n    get:\n      summary: List\n"
	if err := os.WriteFile(filepath.Join(root, "openapi.yaml"), []byte(spec), 0644); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. OpenAPI from confined local file
	res1, err := srv.handleIngestAPI(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_ingest_api",
			Arguments: map[string]any{
				"source":      "openapi",
				"path":        "openapi.yaml",
				"target_slug": "api_acme",
			},
		},
	})
	if err != nil || res1.IsError {
		t.Fatalf("handleIngestAPI openapi failed: err=%v res=%v", err, res1)
	}
	invPath := "recon/api_acme/api_inventory.json"
	if _, err := provenance.VerifyManifest(root, invPath); err != nil {
		t.Fatalf("expected provenance manifest for api_inventory.json: %v", err)
	}

	// 2. GraphQL introspection from guarded httptest URL
	res2, err := srv.handleIngestAPI(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_ingest_api",
			Arguments: map[string]any{
				"source":      "graphql",
				"url":         gqlSrv.URL + "/graphql",
				"target_slug": "gql_acme",
			},
		},
	})
	if err != nil || res2.IsError {
		t.Fatalf("handleIngestAPI graphql failed: err=%v res=%v", err, res2)
	}
	txt, _ := mcp.AsTextContent(res2.Content[0])
	var parsed struct {
		Inventory struct {
			Total int `json:"total"`
		} `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Inventory.Total != 1 {
		t.Errorf("expected 1 GraphQL query, got %d", parsed.Inventory.Total)
	}
}

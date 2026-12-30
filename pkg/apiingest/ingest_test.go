package apiingest

import (
	"testing"
)

func TestParseOpenAPI_JSONAndYAML(t *testing.T) {
	spec := `
openapi: 3.0.3
info:
  title: Sample API
  version: "1.0"
paths:
  /api/v1/users:
    get:
      summary: List users
      parameters:
        - name: role
          in: query
    post:
      summary: Create user
  /api/v1/invoices/{id}:
    delete:
      summary: Delete invoice
`
	inv, err := ParseOpenAPI([]byte(spec))
	if err != nil {
		t.Fatalf("ParseOpenAPI failed: %v", err)
	}
	if inv.Source != "openapi" || len(inv.Endpoints) != 3 {
		t.Fatalf("expected 3 endpoints from OpenAPI spec, got %+v", inv)
	}
}

func TestParseGraphQLIntrospection(t *testing.T) {
	introspection := `{
		"data": {
			"__schema": {
				"queryType": {"name": "Query"},
				"mutationType": {"name": "Mutation"},
				"types": [
					{
						"name": "Query",
						"fields": [
							{"name": "invoice", "args": [{"name": "id"}]},
							{"name": "users", "args": []}
						]
					},
					{
						"name": "Mutation",
						"fields": [
							{"name": "deleteUser", "args": [{"name": "userId"}]}
						]
					}
				]
			}
		}
	}`
	inv, err := ParseGraphQLIntrospection([]byte(introspection))
	if err != nil {
		t.Fatalf("ParseGraphQLIntrospection failed: %v", err)
	}
	if inv.Source != "graphql" || len(inv.Endpoints) != 3 {
		t.Fatalf("expected 3 GraphQL operations (2 queries + 1 mutation), got %+v", inv)
	}
}

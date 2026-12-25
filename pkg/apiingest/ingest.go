package apiingest

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// APIEndpoint represents a single parsed API operation from OpenAPI/Swagger or GraphQL.
type APIEndpoint struct {
	Method     string   `json:"method"`
	Path       string   `json:"path"`
	Operation  string   `json:"operation,omitempty"`
	Summary    string   `json:"summary,omitempty"`
	Parameters []string `json:"parameters,omitempty"`
}

// APIInventory is the structured inventory written to recon/<slug>/api_inventory.json.
type APIInventory struct {
	Source    string        `json:"source"`
	Title     string        `json:"title,omitempty"`
	Version   string        `json:"version,omitempty"`
	BasePath  string        `json:"base_path,omitempty"`
	Total     int           `json:"total"`
	Endpoints []APIEndpoint `json:"endpoints"`
}

// GraphQLIntrospectionQuery is the standard read-only GraphQL introspection query.
const GraphQLIntrospectionQuery = `{"query":"query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { name kind fields(includeDeprecated: true) { name args { name } } } } }"}`

var validHTTPMethods = map[string]bool{
	"get": true, "post": true, "put": true, "patch": true,
	"delete": true, "head": true, "options": true, "trace": true,
}

// ParseOpenAPI parses an OpenAPI 3.x or Swagger 2.0 document in JSON or YAML format.
func ParseOpenAPI(data []byte) (*APIInventory, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("empty OpenAPI specification")
	}

	var doc struct {
		OpenAPI  string `yaml:"openapi" json:"openapi"`
		Swagger  string `yaml:"swagger" json:"swagger"`
		BasePath string `yaml:"basePath" json:"basePath"`
		Info     struct {
			Title   string `yaml:"title" json:"title"`
			Version string `yaml:"version" json:"version"`
		} `yaml:"info" json:"info"`
		Paths map[string]map[string]struct {
			Summary     string `yaml:"summary" json:"summary"`
			OperationID string `yaml:"operationId" json:"operationId"`
			Parameters  []struct {
				Name string `yaml:"name" json:"name"`
				In   string `yaml:"in" json:"in"`
			} `yaml:"parameters" json:"parameters"`
		} `yaml:"paths" json:"paths"`
	}

	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse OpenAPI/Swagger document: %w", err)
	}
	if len(doc.Paths) == 0 {
		return nil, fmt.Errorf("no paths found in OpenAPI/Swagger document")
	}

	var endpoints []APIEndpoint
	pathKeys := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	for _, p := range pathKeys {
		ops := doc.Paths[p]
		methodKeys := make([]string, 0, len(ops))
		for m := range ops {
			if validHTTPMethods[strings.ToLower(m)] {
				methodKeys = append(methodKeys, m)
			}
		}
		sort.Strings(methodKeys)
		for _, m := range methodKeys {
			op := ops[m]
			var params []string
			for _, prm := range op.Parameters {
				if prm.Name != "" {
					if prm.In != "" {
						params = append(params, prm.In+":"+prm.Name)
					} else {
						params = append(params, prm.Name)
					}
				}
			}
			fullPath := p
			if doc.BasePath != "" && doc.BasePath != "/" && !strings.HasPrefix(p, doc.BasePath) {
				fullPath = strings.TrimRight(doc.BasePath, "/") + "/" + strings.TrimLeft(p, "/")
			}
			endpoints = append(endpoints, APIEndpoint{
				Method:     strings.ToUpper(m),
				Path:       fullPath,
				Operation:  op.OperationID,
				Summary:    op.Summary,
				Parameters: params,
			})
		}
	}

	return &APIInventory{
		Source:    "openapi",
		Title:     doc.Info.Title,
		Version:   doc.Info.Version,
		BasePath:  doc.BasePath,
		Total:     len(endpoints),
		Endpoints: endpoints,
	}, nil
}

// ParseGraphQLIntrospection parses a GraphQL introspection JSON response into an APIInventory.
func ParseGraphQLIntrospection(data []byte) (*APIInventory, error) {
	var wrapper struct {
		Data struct {
			Schema *gqlSchema `json:"__schema"`
		} `json:"data"`
		Schema *gqlSchema `json:"__schema"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return nil, fmt.Errorf("failed to parse GraphQL introspection JSON: %w", err)
	}
	schema := wrapper.Data.Schema
	if schema == nil {
		schema = wrapper.Schema
	}
	if schema == nil {
		return nil, fmt.Errorf("GraphQL introspection response missing __schema")
	}

	rootKind := map[string]string{}
	if schema.QueryType != nil && schema.QueryType.Name != "" {
		rootKind[schema.QueryType.Name] = "QUERY"
	}
	if schema.MutationType != nil && schema.MutationType.Name != "" {
		rootKind[schema.MutationType.Name] = "MUTATION"
	}
	if schema.SubscriptionType != nil && schema.SubscriptionType.Name != "" {
		rootKind[schema.SubscriptionType.Name] = "SUBSCRIPTION"
	}

	var endpoints []APIEndpoint
	for _, t := range schema.Types {
		kind, ok := rootKind[t.Name]
		if !ok {
			continue
		}
		for _, f := range t.Fields {
			if strings.HasPrefix(f.Name, "__") {
				continue
			}
			var args []string
			for _, a := range f.Args {
				if a.Name != "" {
					args = append(args, a.Name)
				}
			}
			endpoints = append(endpoints, APIEndpoint{
				Method:     kind,
				Path:       "/graphql#" + f.Name,
				Operation:  f.Name,
				Parameters: args,
			})
		}
	}

	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].Method == endpoints[j].Method {
			return endpoints[i].Operation < endpoints[j].Operation
		}
		return endpoints[i].Method < endpoints[j].Method
	})

	return &APIInventory{
		Source:    "graphql",
		Total:     len(endpoints),
		Endpoints: endpoints,
	}, nil
}

type gqlSchema struct {
	QueryType        *gqlNamed `json:"queryType"`
	MutationType     *gqlNamed `json:"mutationType"`
	SubscriptionType *gqlNamed `json:"subscriptionType"`
	Types            []struct {
		Name   string `json:"name"`
		Fields []struct {
			Name string `json:"name"`
			Args []struct {
				Name string `json:"name"`
			} `json:"args"`
		} `json:"fields"`
	} `json:"types"`
}

type gqlNamed struct {
	Name string `json:"name"`
}

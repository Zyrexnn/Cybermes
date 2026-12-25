package apiingest

import (
	"encoding/json"
	"fmt"
	"strings"
)

// GraphQLProbe is a request body plus what a positive result looks like.
type GraphQLProbe struct {
	Kind  string `json:"kind"`
	Query string `json:"query"`
	// Aliases is the alias count for the batching probe.
	Aliases int `json:"aliases,omitempty"`
	// Depth is the nesting depth for the depth probe.
	Depth int `json:"depth,omitempty"`
}

// ProbeVerdict is the outcome of one GraphQL probe.
type ProbeVerdict struct {
	Confirmed bool   `json:"confirmed"`
	Reason    string `json:"reason"`
	Evidence  string `json:"evidence,omitempty"`
}

// AliasProbe builds one query that requests many aliases of __typename. A server
// without alias limits answers every alias, which lets one request carry the work
// of many — the basis of rate-limit and brute-force bypass.
func AliasProbe(nonce string, count int) string {
	if count <= 0 {
		count = 25
	}
	var sb strings.Builder
	sb.WriteString(`{"query":"query CybermesAliasProbe {`)
	for i := 0; i < count; i++ {
		fmt.Fprintf(&sb, " a%d:__typename", i)
	}
	// A comment carries the nonce so a response can be correlated to this run.
	fmt.Fprintf(&sb, ` #%s`, nonce)
	sb.WriteString(`"}`)
	return sb.String()
}

// DepthProbe builds a syntactically valid query nested `depth` levels deep using an
// unknown field name. A server without depth limiting parses all levels and only then
// complains about the unknown field; a depth-limited server rejects earlier.
func DepthProbe(depth int) (string, int) {
	if depth <= 0 {
		depth = 12
	}
	var sb strings.Builder
	sb.WriteString(`{"query":"{ `)
	for i := 0; i < depth-1; i++ {
		sb.WriteString("a1b2c3d4 { ")
	}
	sb.WriteString("__typename ")
	for i := 0; i < depth; i++ {
		sb.WriteString("} ")
	}
	sb.WriteString(`"}`)
	return sb.String(), depth
}

// EvaluateAlias reads the response to an AliasProbe.
func EvaluateAlias(body string, expectedAliases int) ProbeVerdict {
	var parsed struct {
		Data   map[string]any   `json:"data"`
		Errors []map[string]any `json:"errors"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return ProbeVerdict{Reason: "response is not valid JSON"}
	}
	resolved := 0
	for _, v := range parsed.Data {
		if v != nil && v != "" {
			resolved++
		}
	}
	if resolved == 0 {
		if len(parsed.Errors) > 0 {
			return ProbeVerdict{Reason: "server rejected the batched query (batching appears limited)"}
		}
		return ProbeVerdict{Reason: "no alias resolved; inconclusive"}
	}
	if resolved >= expectedAliases {
		return ProbeVerdict{
			Confirmed: true,
			Reason:    fmt.Sprintf("all %d aliases resolved in a single request (no alias batching limit)", resolved),
			Evidence:  fmt.Sprintf("resolved=%d", resolved),
		}
	}
	return ProbeVerdict{
		Reason:   fmt.Sprintf("only %d/%d aliases resolved; batching appears capped", resolved, expectedAliases),
		Evidence: fmt.Sprintf("resolved=%d", resolved),
	}
}

// depthLimitMarkers indicate the server rejected the query for being too deep.
var depthLimitMarkers = []string{"depth", "too deep", "max depth", "maximum depth", "complexity", "nesting"}

// EvaluateDepth reads the response to a DepthProbe. A field-level validation error means
// the parser walked the whole query, so no depth limit stopped it. An explicit depth or
// complexity error means the limit is enforced.
func EvaluateDepth(body string, depth int) ProbeVerdict {
	var parsed struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return ProbeVerdict{Reason: "response is not valid JSON"}
	}
	for _, e := range parsed.Errors {
		lower := strings.ToLower(e.Message)
		for _, marker := range depthLimitMarkers {
			if strings.Contains(lower, marker) {
				return ProbeVerdict{
					Reason:   "server enforces a depth or complexity limit",
					Evidence: e.Message,
				}
			}
		}
	}
	if len(parsed.Errors) > 0 {
		// A validation error about a field (not depth) means the whole query was parsed.
		return ProbeVerdict{
			Confirmed: true,
			Reason:    fmt.Sprintf("query nested %d levels deep was fully parsed (no depth limit observed at this depth)", depth),
			Evidence:  parsed.Errors[0].Message,
		}
	}
	if len(parsed.Data) > 0 {
		return ProbeVerdict{
			Confirmed: true,
			Reason:    fmt.Sprintf("query nested %d levels deep returned data (no depth limit observed)", depth),
		}
	}
	return ProbeVerdict{Reason: "inconclusive response"}
}

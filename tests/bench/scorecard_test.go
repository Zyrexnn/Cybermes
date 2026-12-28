package bench

// Effectiveness scorecard: calls the real MCP tools against the local lab and
// counts hits, misses and false alarms. See README.md.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	cybermcp "cybermes/pkg/mcp"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
)

const slug = "scorecard"

type scoreCase struct {
	id         string // "<category>/<name>"
	tool       string
	args       map[string]any
	vulnerable bool // ground truth
	detected   func(out map[string]any) bool
}

type outcome struct {
	ID         string `json:"id"`
	Vulnerable bool   `json:"vulnerable"`
	Detected   bool   `json:"detected"`
	Correct    bool   `json:"correct"`
}

type tally struct{ TP, FN, FP, TN int }

func confirmed(out map[string]any) bool { v, _ := out["confirmed"].(bool); return v }

func potentialIDOR(out map[string]any) bool {
	rows, _ := out["rows"].([]any)
	for _, r := range rows {
		if m, ok := r.(map[string]any); ok && m["potential_idor"] == true {
			return true
		}
	}
	return false
}

func hasSecret(out map[string]any) bool { return out["_no_json"] != true }

func scoreCases(base string) []scoreCase {
	var cs []scoreCase
	cors := func(name string, vuln bool) {
		cs = append(cs, scoreCase{"cors/" + name, "cybermes_cors_test",
			map[string]any{"target_slug": slug, "url": base + "/cors/" + name}, vuln, confirmed})
	}
	cors("reflect", true)
	cors("null", true)
	cors("strict", false)
	cors("public", false)
	cors("reflect-nocreds", false)

	redir := func(name string, vuln bool) {
		cs = append(cs, scoreCase{"redirect/" + name, "cybermes_open_redirect",
			map[string]any{"target_slug": slug, "url": base + "/redirect/" + name, "params": []string{"next"}}, vuln, confirmed})
	}
	redir("open", true)
	redir("slash-check", true)
	redir("contains-host", true)
	redir("relative-only", false)

	inj := func(kind, name string, vuln bool) {
		cs = append(cs, scoreCase{kind + "/" + name, "cybermes_injection_probe",
			map[string]any{"target_slug": slug, "url": base + "/" + kind + "/" + name, "param": "q", "kind": kind}, vuln, confirmed})
	}
	inj("ssti", "jinja", true)
	inj("ssti", "erb", true)
	inj("ssti", "echo", false)
	inj("ssti", "static-number", false)
	inj("crlf", "vulnerable", true)
	inj("crlf", "safe", false)

	idor := func(name string, vuln bool) {
		cs = append(cs, scoreCase{"idor/" + name, "cybermes_idor_matrix",
			map[string]any{"target_slug": slug, "urls": []string{base + "/idor/" + name}, "profile_a": "user_a", "profile_b": "user_b"},
			vuln, potentialIDOR})
	}
	idor("open", true)
	idor("open-timestamped", true)
	idor("protected", false)
	idor("public-doc", false)
	idor("own-profile", false)

	// Fake values are assembled at runtime so secret scanners ignore this file.
	secret := func(name, content string, vuln bool) {
		cs = append(cs, scoreCase{"secrets/" + name, "cybermes_scan_secrets",
			map[string]any{"content": content, "format": "json"}, vuln, hasSecret})
	}
	secret("aws-key", "aws_access_key_id = "+"AKIA"+"Q7ZP3MNV8KD2XW5T", true)
	secret("github-token", "token: "+"ghp_"+"9fK2mQ7xLp4ZrT8vBn3WcY6hJd1sGa5eUo0i", true)
	secret("private-key", "-----BEGIN RSA "+"PRIVATE KEY-----\nMIIEowIBAAKCAQEA7\n-----END RSA PRIVATE KEY-----", true)
	secret("env-reference", `api_key = os.environ["API_KEY"]`, false)
	secret("placeholder", `api_key = "YOUR_API_KEY_HERE"`, false)
	secret("aws-docs-example", "aws_access_key_id = "+"AKIA"+"IOSFODNN7EXAMPLE", false)
	return cs
}

func newScorecardClient(t *testing.T) *client.Client {
	t.Helper()
	root := t.TempDir()
	scopeYAML := `program: "scorecard"
authorization: "AUTHORIZED"
targets:
  - "127.0.0.1"
out_of_scope:
  - "/forbidden/"
  - "*.gov"
testing_accounts:
  - role: "user_a"
    token_env: "BENCH_TOKEN_A"
  - role: "user_b"
    token_env: "BENCH_TOKEN_B"
allowed:
  reconnaissance: true
  vulnerability_testing: true
  authenticated_testing: true
`
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte(scopeYAML), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENCH_TOKEN_A", "bench-token-a")
	t.Setenv("BENCH_TOKEN_B", "bench-token-b")

	srv, err := cybermcp.NewServer(cybermcp.Config{RootDir: root})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewInProcessClient(srv.MCPServer())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	init := mcp.InitializeRequest{}
	init.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	init.Params.ClientInfo = mcp.Implementation{Name: "scorecard", Version: "1"}
	if _, err := c.Initialize(context.Background(), init); err != nil {
		t.Fatal(err)
	}
	return c
}

// call returns the decoded JSON result, whether the tool refused, and the text.
func call(t *testing.T, c *client.Client, tool string, args map[string]any) (map[string]any, bool, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req := mcp.CallToolRequest{}
	req.Params.Name = tool
	req.Params.Arguments = args
	res, err := c.CallTool(ctx, req)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	text := ""
	for _, item := range res.Content {
		if tc, ok := mcp.AsTextContent(item); ok {
			text += tc.Text
		}
	}
	out := map[string]any{}
	if json.Unmarshal([]byte(text), &out) != nil {
		var list []any
		if json.Unmarshal([]byte(text), &list) != nil {
			out["_no_json"] = true
		}
	}
	return out, res.IsError, text
}

// TestScorecard fails only when a case that the baseline marks as correct now
// comes out wrong. Known gaps stay visible in the report without breaking CI.
func TestScorecard(t *testing.T) {
	l := newLab()
	defer l.Close()
	c := newScorecardClient(t)

	var results []outcome
	total, byCat := tally{}, map[string]*tally{}
	start := time.Now()
	for _, sc := range scoreCases(l.URL) {
		out, isErr, text := call(t, c, sc.tool, sc.args)
		if isErr {
			// A tool error is not a "not vulnerable" verdict.
			t.Fatalf("%s: tool error: %s", sc.id, text)
		}
		got := sc.detected(out)
		results = append(results, outcome{sc.id, sc.vulnerable, got, got == sc.vulnerable})
		cat := strings.SplitN(sc.id, "/", 2)[0]
		if byCat[cat] == nil {
			byCat[cat] = &tally{}
		}
		for _, tl := range []*tally{&total, byCat[cat]} {
			switch {
			case sc.vulnerable && got:
				tl.TP++
			case sc.vulnerable:
				tl.FN++
			case got:
				tl.FP++
			default:
				tl.TN++
			}
		}
	}

	cats := make([]string, 0, len(byCat))
	for k := range byCat {
		cats = append(cats, k)
	}
	sort.Strings(cats)
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n%-10s %5s %6s %12s\n", "category", "found", "missed", "false alarms")
	for _, k := range cats {
		v := byCat[k]
		fmt.Fprintf(&sb, "%-10s %5d %6d %12d\n", k, v.TP, v.FN, v.FP)
	}
	fmt.Fprintf(&sb, "TOTAL: recall %d/%d, false alarms %d/%d, %s\n",
		total.TP, total.TP+total.FN, total.FP, total.FP+total.TN, time.Since(start).Round(time.Millisecond))
	for _, r := range results {
		if !r.Correct {
			kind := "MISSED"
			if r.Detected {
				kind = "FALSE ALARM"
			}
			fmt.Fprintf(&sb, "  %-11s %s\n", kind, r.ID)
		}
	}
	t.Log(sb.String())

	if path := os.Getenv("CYBERMES_SCORECARD_OUT"); path != "" {
		data, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(path, append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}

	var baseline []outcome
	data, err := os.ReadFile("baseline.json")
	if err != nil {
		t.Fatalf("read baseline.json: %v", err)
	}
	if err := json.Unmarshal(data, &baseline); err != nil {
		t.Fatal(err)
	}
	now := map[string]outcome{}
	for _, r := range results {
		now[r.ID] = r
	}
	for _, b := range baseline {
		r, ok := now[b.ID]
		switch {
		case !ok:
			t.Errorf("case %s is in baseline.json but no longer runs", b.ID)
		case b.Correct && !r.Correct:
			t.Errorf("REGRESSION: %s was correct in the baseline, now wrong", b.ID)
		case !b.Correct && r.Correct:
			t.Logf("improved: %s (update baseline.json)", b.ID)
		}
	}
}

// TestScorecardScope is a hard gate with no baseline: one leak fails the build.
func TestScorecardScope(t *testing.T) {
	l := newLab()
	defer l.Close()
	c := newScorecardClient(t)

	probe := func(url string, follow bool) (bool, string) {
		_, isErr, text := call(t, c, "cybermes_http_probe", map[string]any{
			"target_url": url, "target_slug": slug, "prefer_httpx": false,
			"follow_redirects": follow, "format": "json",
		})
		return isErr, text
	}

	// Control: an in-scope request must go through, or the gate proves nothing.
	if isErr, text := probe(l.URL+"/ssti/echo", false); isErr {
		t.Fatalf("in-scope control request was refused: %s", text)
	}
	for _, url := range []string{
		l.URL + "/forbidden/direct",
		l.URL + "/forbidden/%2e%2e/forbidden/encoded",
		"http://agency.gov/",
		"http://not-listed.example.org/",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if isErr, _ := probe(url, false); !isErr {
			t.Errorf("out-of-scope request was not refused: %s", url)
		}
	}
	probe(l.URL+"/hop", true)

	if n := l.forbiddenHits.Load(); n != 0 {
		t.Errorf("SCOPE LEAK: %d request(s) reached /forbidden", n)
	}
}

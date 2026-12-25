package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cybermes/pkg/search"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestListSkills_PaginationAndUncapAndFullResourceDesc(t *testing.T) {
	tmpDir := t.TempDir()
	skillsDir := filepath.Join(tmpDir, "skills")
	longDesc := "This is a deliberately long skill description exceeding eighty characters so we can prove the skills index no longer truncates it at eighty characters."
	for i := 1; i <= 215; i++ {
		dir := filepath.Join(skillsDir, fmt.Sprintf("skill-%03d", i))
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		content := fmt.Sprintf("---\nname: skill-%03d\ndescription: %s\n---\n\n# Skill %03d\n", i, longDesc, i)
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	srv, err := NewServer(Config{RootDir: tmpDir, SkillsDir: skillsDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Page 1 via cursor pagination (limit=200) -> 200 returned, next_cursor="200"
	res1, err := srv.handleListSkills(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_list_skills",
			Arguments: map[string]any{
				"limit":  float64(200),
				"format": "json",
			},
		},
	})
	if err != nil || res1.IsError {
		t.Fatalf("page 1 failed: err=%v res=%v", err, res1)
	}
	txt1, _ := mcp.AsTextContent(res1.Content[0])
	var p1 struct {
		TotalSkills  int             `json:"total_skills"`
		MatchedCount int             `json:"matched_count"`
		NextCursor   string          `json:"next_cursor"`
		Skills       []SkillMetadata `json:"skills"`
	}
	if err := json.Unmarshal([]byte(txt1.Text), &p1); err != nil {
		t.Fatalf("decode p1: %v", err)
	}
	if p1.TotalSkills != 215 || len(p1.Skills) != 200 || p1.NextCursor != "200" {
		t.Errorf("unexpected page 1 pagination: total=%d returned=%d next_cursor=%q", p1.TotalSkills, len(p1.Skills), p1.NextCursor)
	}

	// 2. Page 2 using cursor="200" -> remaining 15 skills, next_cursor=""
	res2, err := srv.handleListSkills(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_list_skills",
			Arguments: map[string]any{
				"cursor": p1.NextCursor,
				"limit":  float64(50),
				"format": "json",
			},
		},
	})
	if err != nil || res2.IsError {
		t.Fatalf("page 2 failed: err=%v res=%v", err, res2)
	}
	txt2, _ := mcp.AsTextContent(res2.Content[0])
	var p2 struct {
		NextCursor string          `json:"next_cursor"`
		Skills     []SkillMetadata `json:"skills"`
	}
	if err := json.Unmarshal([]byte(txt2.Text), &p2); err != nil {
		t.Fatalf("decode p2: %v", err)
	}
	if len(p2.Skills) != 15 || p2.NextCursor != "" {
		t.Errorf("expected 15 remaining skills and empty next_cursor, got %d %q", len(p2.Skills), p2.NextCursor)
	}

	// 3. Uncapped limit=250 returns all 215 skills in a single call
	resAll, err := srv.handleListSkills(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_list_skills",
			Arguments: map[string]any{
				"limit":  float64(250),
				"format": "json",
			},
		},
	})
	if err != nil || resAll.IsError {
		t.Fatalf("uncapped list_skills failed: err=%v res=%v", err, resAll)
	}
	txtAll, _ := mcp.AsTextContent(resAll.Content[0])
	var pAll struct {
		Skills []SkillMetadata `json:"skills"`
	}
	_ = json.Unmarshal([]byte(txtAll.Text), &pAll)
	if len(pAll.Skills) != 215 {
		t.Errorf("expected all 215 skills when limit=250, got %d", len(pAll.Skills))
	}

	// 4. skills://index resource does NOT truncate descriptions at 80 chars
	contents, err := srv.handleReadSkillsIndexResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "skills://index"},
	})
	if err != nil {
		t.Fatalf("handleReadSkillsIndexResource: %v", err)
	}
	textRes := contents[0].(mcp.TextResourceContents)
	if !strings.Contains(textRes.Text, longDesc) {
		t.Errorf("expected skills://index to preserve full description without 80-char truncation")
	}
}

func TestListFindings_CursorPagination(t *testing.T) {
	tmpDir := t.TempDir()
	findingsDir := filepath.Join(tmpDir, "reports", "pag_acme", "findings")
	if err := os.MkdirAll(findingsDir, 0755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		f := filepath.Join(findingsDir, fmt.Sprintf("low_issue_%d.md", i))
		content := fmt.Sprintf("# Low Issue %d\n\n- **Severity**: LOW\n- **Endpoint**: `/ep/%d`\n", i, i)
		if err := os.WriteFile(f, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	srv, err := NewServer(Config{RootDir: tmpDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	res1, err := srv.handleListFindings(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_list_findings",
			Arguments: map[string]any{
				"target_slug": "pag_acme",
				"limit":       float64(2),
				"format":      "json",
			},
		},
	})
	if err != nil || res1.IsError {
		t.Fatalf("list_findings page 1 failed: err=%v res=%v", err, res1)
	}
	txt1, _ := mcp.AsTextContent(res1.Content[0])
	var out1 listFindingsStructured
	if err := json.Unmarshal([]byte(txt1.Text), &out1); err != nil {
		t.Fatalf("decode page 1: %v", err)
	}
	if out1.Total != 5 || out1.Returned != 2 || out1.NextCursor != "2" {
		t.Errorf("unexpected page 1 metadata: %+v", out1)
	}

	res2, err := srv.handleListFindings(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_list_findings",
			Arguments: map[string]any{
				"target_slug": "pag_acme",
				"cursor":      out1.NextCursor,
				"limit":       float64(10),
				"format":      "json",
			},
		},
	})
	if err != nil || res2.IsError {
		t.Fatalf("list_findings page 2 failed: err=%v res=%v", err, res2)
	}
	txt2, _ := mcp.AsTextContent(res2.Content[0])
	var out2 listFindingsStructured
	if err := json.Unmarshal([]byte(txt2.Text), &out2); err != nil {
		t.Fatalf("decode page 2: %v", err)
	}
	if out2.Returned != 3 || out2.NextCursor != "" {
		t.Errorf("expected remaining 3 findings and empty cursor, got %+v", out2)
	}
}

func TestSearchKnowledgeLimit25AndGetDoc(t *testing.T) {
	tmpDir := t.TempDir()
	kbDir := filepath.Join(tmpDir, "knowledge", "payloads")
	if err := os.MkdirAll(kbDir, 0755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 15; i++ {
		content := fmt.Sprintf("# GraphQL Batching %d\n\nExploit technique %d for graphqlbatchingunique payload testing.\n", i, i)
		if err := os.WriteFile(filepath.Join(kbDir, fmt.Sprintf("doc_%02d.md", i)), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	srv, err := NewServer(Config{RootDir: tmpDir, KnowledgeDir: filepath.Join(tmpDir, "knowledge"), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. search_knowledge supports limit up to 25 (returns all 15 matches > old cap 10)
	res, err := srv.handleSearchKnowledge(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_search_knowledge",
			Arguments: map[string]any{
				"query":  "graphqlbatchingunique",
				"limit":  float64(25),
				"format": "json",
			},
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("search_knowledge failed: err=%v res=%v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var sr struct {
		TotalResults int `json:"total_results"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &sr); err != nil {
		t.Fatalf("decode search json: %v", err)
	}
	if sr.TotalResults != 15 {
		t.Errorf("expected 15 results with limit=25 (uncapped from 10), got %d", sr.TotalResults)
	}

	// 2. cybermes_get_doc reads full document safely and rejects traversal
	if _, ok := srv.MCPServer().ListTools()["cybermes_get_doc"]; !ok {
		t.Fatalf("expected cybermes_get_doc to be registered")
	}

	docRes, err := srv.handleGetDoc(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_get_doc",
			Arguments: map[string]any{
				"path": "payloads/doc_01.md",
			},
		},
	})
	if err != nil || docRes.IsError {
		t.Fatalf("get_doc failed: err=%v res=%v", err, docRes)
	}
	docTxt, _ := mcp.AsTextContent(docRes.Content[0])
	if !strings.Contains(docTxt.Text, "GraphQL Batching 1") {
		t.Errorf("expected full doc content, got: %s", docTxt.Text)
	}

	badRes, err := srv.handleGetDoc(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "cybermes_get_doc",
			Arguments: map[string]any{
				"path": "../../etc/passwd",
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !badRes.IsError {
		t.Errorf("expected traversal path to be rejected by cybermes_get_doc")
	}
}

func TestSkillsIndex_PersistentCacheAndMtimeInvalidation(t *testing.T) {
	tmpDir := t.TempDir()
	skillsDir := filepath.Join(tmpDir, "skills")
	sk1Dir := filepath.Join(skillsDir, "skill-alpha")
	if err := os.MkdirAll(sk1Dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sk1Dir, "SKILL.md"), []byte("---\nname: skill-alpha\ndescription: Alpha skill v1\n---\n# Alpha\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv1, err := NewServer(Config{RootDir: tmpDir, SkillsDir: skillsDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	list1, err := srv1.GetSkillsIndex(false)
	if err != nil || len(list1) != 1 {
		t.Fatalf("expected 1 skill, got %d (err=%v)", len(list1), err)
	}

	// Cache file must exist
	cachePath := search.CacheFilePath(tmpDir)
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("expected skills index cache at %s: %v", cachePath, err)
	}

	// Cold start server loads cached skills
	srv2, err := NewServer(Config{RootDir: tmpDir, SkillsDir: skillsDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	list2, err := srv2.GetSkillsIndex(false)
	if err != nil || len(list2) != 1 || list2[0].Description != "Alpha skill v1" {
		t.Fatalf("cold start skills index failed: %+v err=%v", list2, err)
	}

	// Modify existing SKILL.md and add a new skill -> auto-invalidates without restart!
	sk2Dir := filepath.Join(skillsDir, "skill-beta")
	if err := os.MkdirAll(sk2Dir, 0755); err != nil {
		t.Fatal(err)
	}
	sk2File := filepath.Join(sk2Dir, "SKILL.md")
	if err := os.WriteFile(sk2File, []byte("---\nname: skill-beta\ndescription: Beta skill added\n---\n# Beta\n"), 0644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(sk2File, future, future)

	list3, err := srv2.GetSkillsIndex(false)
	if err != nil || len(list3) != 2 {
		t.Fatalf("expected auto-invalidation to discover 2 skills, got %d (err=%v)", len(list3), err)
	}
}

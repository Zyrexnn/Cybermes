package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerKnowledgeTools() {
	tool := mcp.NewTool(
		"cybermes_search_knowledge",
		mcp.WithDescription("Search the Cybermes curated offensive security knowledge base (PayloadsAllTheThings, HackTricks, Strix, Claude-BugHunter) with sub-50ms deterministic ranking for exploit payloads, bypasses, and methodology snippets."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"query",
			mcp.Required(),
			mcp.Description("The security search query, attack technique, parameter type, or vulnerability pattern (e.g. 'jwt none algorithm bypass', 'idor tenant isolation', 'sqli time based blind')."),
		),
		mcp.WithString(
			"source",
			mcp.Description("Knowledge base source filter. Options: 'all' (default), 'payloads' (PayloadsAllTheThings), 'hacktricks', 'claude' (Claude-BugHunter), 'strix', 'hack'."),
			mcp.Enum("all", "payloads", "hacktricks", "claude", "strix", "hack"),
			mcp.DefaultString("all"),
		),
		mcp.WithInteger(
			"limit",
			mcp.Description("Maximum number of top-ranked snippets to return (default: 3, max: 25)."),
			mcp.DefaultNumber(3),
		),
		mcp.WithInteger(
			"max_len",
			mcp.Description("Maximum character length per snippet before safe chunking (default: 1400)."),
			mcp.DefaultNumber(1400),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output formatting. Options: 'markdown' (default readable block) or 'json' (structured data)."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	getDocTool := mcp.NewTool(
		"cybermes_get_doc",
		mcp.WithDescription("Retrieve the complete contents (or a line window) of a knowledge base document under knowledge/, guarded by symlink-safe path containment."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"path",
			mcp.Required(),
			mcp.Description("Relative path to a knowledge document (e.g. 'payloads/SQL Injection/README.md' or 'knowledge/payloads/SQL Injection/README.md')."),
		),
		mcp.WithInteger(
			"offset_line",
			mcp.Description("Optional zero-based starting line offset (default: 0)."),
			mcp.DefaultNumber(0),
		),
		mcp.WithInteger(
			"max_lines",
			mcp.Description("Optional maximum number of lines to return (default: 0 = full document up to 4 MB safety cap)."),
			mcp.DefaultNumber(0),
		),
	)

	s.mcpServer.AddTool(tool, s.handleSearchKnowledge)
	s.mcpServer.AddTool(getDocTool, s.handleGetDoc)
}

func (s *Server) handleSearchKnowledge(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	query, err := request.RequireString("query")
	if err != nil || strings.TrimSpace(query) == "" {
		return mcp.NewToolResultError("Missing required parameter: 'query'"), nil
	}

	source := request.GetString("source", "all")
	limit := request.GetInt("limit", 3)
	if limit <= 0 {
		limit = 3
	}
	if limit > 25 {
		limit = 25
	}

	maxLen := request.GetInt("max_len", 1400)
	if maxLen <= 0 {
		maxLen = 1400
	}

	format := request.GetString("format", "markdown")

	results, err := s.searcher.Search(query, source, limit, maxLen)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Knowledge search error: %v", err)), nil
	}

	if len(results) == 0 {
		return mcp.NewToolResultText(fmt.Sprintf("🔍 No high-signal knowledge snippets found for query: '%s' (Source: %s).", query, source)), nil
	}

	if format == "json" {
		out := map[string]any{
			"query":         query,
			"source":        source,
			"total_results": len(results),
			"snippets":      results,
		}
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("JSON marshal error: %v", err)), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### 📚 Cybermes Knowledge Base: `%s` (Found %d snippets)\n\n", query, len(results)))

	for i, r := range results {
		sb.WriteString(fmt.Sprintf("#### Snippet #%d | Score: %d | Source: `[%s]`\n", i+1, r.Score, r.SourceKB))
		sb.WriteString(fmt.Sprintf("- **Location**: `%s:%d`\n", r.File, r.StartLine))
		if r.Heading != "" {
			sb.WriteString(fmt.Sprintf("- **Section**: %s\n\n", r.Heading))
		} else {
			sb.WriteString("\n")
		}
		sb.WriteString("```markdown\n")
		sb.WriteString(strings.TrimSpace(r.Content))
		sb.WriteString("\n```\n\n")
	}

	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleGetDoc(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rawPath := strings.TrimSpace(request.GetString("path", ""))
	if rawPath == "" {
		return mcp.NewToolResultError("Missing required parameter: 'path'"), nil
	}
	if filepath.IsAbs(rawPath) {
		return mcp.NewToolResultError("path must be relative to knowledge/"), nil
	}

	normRel := filepath.ToSlash(filepath.Clean(rawPath))
	if strings.HasPrefix(normRel, "knowledge/") {
		normRel = strings.TrimPrefix(normRel, "knowledge/")
	}

	absPath := filepath.Join(s.cfg.KnowledgeDir, filepath.FromSlash(normRel))
	if !isSafeSubpath(s.cfg.KnowledgeDir, absPath) {
		return mcp.NewToolResultError(fmt.Sprintf("Access Denied: document path %q escapes knowledge directory", rawPath)), nil
	}

	fi, err := os.Stat(absPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Document not found: %v", err)), nil
	}
	if !fi.Mode().IsRegular() {
		return mcp.NewToolResultError("Document path must point to a regular file"), nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to open document: %v", err)), nil
	}
	defer f.Close()

	const maxDocBytes = 4 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxDocBytes+1))
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to read document: %v", err)), nil
	}
	truncated := len(data) > maxDocBytes
	if truncated {
		data = data[:maxDocBytes]
	}

	content := string(data)
	offsetLine := request.GetInt("offset_line", 0)
	if offsetLine < 0 {
		offsetLine = 0
	}
	maxLines := request.GetInt("max_lines", 0)

	if offsetLine > 0 || maxLines > 0 {
		lines := strings.Split(content, "\n")
		if offsetLine >= len(lines) {
			content = ""
		} else {
			end := len(lines)
			if maxLines > 0 && offsetLine+maxLines < end {
				end = offsetLine + maxLines
			}
			content = strings.Join(lines[offsetLine:end], "\n")
		}
	}

	if truncated {
		content += "\n\n... [truncated at 4 MB safety limit]"
	}
	return mcp.NewToolResultText(content), nil
}

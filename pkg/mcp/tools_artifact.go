package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

type readArtifactResponse struct {
	UntrustedTargetContent bool     `json:"untrusted_target_content"`
	ContentSecurityNote    string   `json:"content_security_note"`
	Path                   string   `json:"path"`
	TotalLines             int      `json:"total_lines"`
	MatchedLines           int      `json:"matched_lines"`
	Offset                 int      `json:"offset"`
	Returned               int      `json:"returned"`
	NextOffset             int      `json:"next_offset"`
	Lines                  []string `json:"lines"`
}

func (s *Server) registerArtifactTools() {
	tool := mcp.NewTool(
		"cybermes_read_artifact",
		mcp.WithDescription("Read saved raw recon or report artifacts under recon/ or reports/ with optional grep filtering and offset/limit pagination. Strictly confined by symlink-safe path guards."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to the artifact file under recon/ or reports/ (e.g. 'recon/example_com/fuzz.txt')."),
		),
		mcp.WithString(
			"grep",
			mcp.Description("Optional case-insensitive substring filter applied to lines before offset/limit slicing."),
		),
		mcp.WithNumber(
			"offset",
			mcp.Description("Zero-based starting line index within matched lines (default: 0)."),
			mcp.DefaultNumber(0),
		),
		mcp.WithNumber(
			"limit",
			mcp.Description("Maximum number of lines to return (default: 100, max: 1000)."),
			mcp.DefaultNumber(100),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'json' (default structured response) or 'markdown'."),
			mcp.Enum("json", "markdown"),
			mcp.DefaultString("json"),
		),
	)

	s.mcpServer.AddTool(tool, s.handleReadArtifact)
}

func (s *Server) handleReadArtifact(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rawPath := strings.TrimSpace(request.GetString("path", ""))
	if rawPath == "" {
		return mcp.NewToolResultError("path parameter is required"), nil
	}
	if filepath.IsAbs(rawPath) {
		return mcp.NewToolResultError("path must be relative to workspace root (under recon/ or reports/)"), nil
	}

	grepTerm := request.GetString("grep", "")
	grepLower := strings.ToLower(grepTerm)

	offset := request.GetInt("offset", 0)
	if offset < 0 {
		offset = 0
	}
	limit := request.GetInt("limit", 100)
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	cleanRel := filepath.Clean(rawPath)
	absPath := filepath.Join(s.cfg.RootDir, cleanRel)

	reconBase := filepath.Join(s.cfg.RootDir, "recon")
	reportsBase := filepath.Join(s.cfg.RootDir, "reports")
	if !isSafeSubpath(reconBase, absPath) && !isSafeSubpath(reportsBase, absPath) {
		return mcp.NewToolResultError(fmt.Sprintf("Access Denied: artifact path '%s' must reside inside recon/ or reports/ without symlink escape", rawPath)), nil
	}

	fi, err := os.Stat(absPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Artifact not found: %v", err)), nil
	}
	if fi.IsDir() {
		return mcp.NewToolResultError("Artifact path points to a directory; provide a file path"), nil
	}
	if !fi.Mode().IsRegular() {
		return mcp.NewToolResultError("Artifact path must point to a regular file"), nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to open artifact: %v", err)), nil
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allow lines up to 6 MB so full 4 MB single-line HTTP responses never hit bufio.ErrTooLong
	scanner.Buffer(make([]byte, 64*1024), 6*1024*1024)

	totalLines := 0
	matchedLines := 0
	resultLines := make([]string, 0, min(limit, 100))

	for scanner.Scan() {
		line := scanner.Text()
		totalLines++
		if grepLower != "" && !strings.Contains(strings.ToLower(line), grepLower) {
			continue
		}
		if matchedLines >= offset && len(resultLines) < limit {
			resultLines = append(resultLines, line)
		}
		matchedLines++
	}
	if err := scanner.Err(); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed reading artifact: %v", err)), nil
	}

	nextOffset := -1
	if offset+len(resultLines) < matchedLines {
		nextOffset = offset + len(resultLines)
	}

	resp := readArtifactResponse{
		UntrustedTargetContent: true,
		ContentSecurityNote:    untrustedTargetContentNote,
		Path:                   filepath.ToSlash(cleanRel),
		TotalLines:             totalLines,
		MatchedLines:           matchedLines,
		Offset:                 offset,
		Returned:               len(resultLines),
		NextOffset:             nextOffset,
		Lines:                  resultLines,
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# 📄 Artifact: `%s`\n\n", resp.Path))
		sb.WriteString(fmt.Sprintf("> ⚠️ `[UNTRUSTED_TARGET_CONTENT]` %s\n\n", untrustedTargetContentNote))
		sb.WriteString(fmt.Sprintf("- **Total Lines**: `%d` | **Matched**: `%d` | **Returned**: `%d` | **Offset**: `%d` | **Next Offset**: `%d`\n\n",
			resp.TotalLines, resp.MatchedLines, resp.Returned, resp.Offset, resp.NextOffset))
		if len(resp.Lines) == 0 {
			sb.WriteString("_No matching lines in requested range._\n")
		} else {
			sb.WriteString("```text\n")
			for _, l := range resp.Lines {
				sb.WriteString(l)
				sb.WriteString("\n")
			}
			sb.WriteString("```\n")
		}
		return mcp.NewToolResultText(sb.String()), nil
	}

	data, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to marshal artifact response: %v", err)), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

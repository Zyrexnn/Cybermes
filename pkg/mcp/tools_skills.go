package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"cybermes/pkg/search"
	"github.com/mark3labs/mcp-go/mcp"
)

// SkillMetadata holds summary information parsed from a skill's SKILL.md.
type SkillMetadata struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Sources     string `json:"sources,omitempty"`
	ReportCount int    `json:"report_count,omitempty"`
	Path        string `json:"path"`
}

var (
	// safeSkillSegmentRe validates individual path segments (directory names)
	// within a skill reference. Each segment must start with an alphanumeric
	// character and contain only letters, digits, '-', '_', or '.'.
	safeSkillSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
)

// isValidSkillName reports whether name is a valid skill directory name or
// relative subpath (e.g. "hunt-idor" or "security/academic-platform-audit")
// without any path traversal or invalid characters.
func isValidSkillName(name string) bool {
	s := strings.TrimSpace(name)
	if s == "" {
		return false
	}
	if strings.Contains(s, "\\") || strings.Contains(s, "..") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
		return false
	}
	segments := strings.Split(s, "/")
	if len(segments) > 4 {
		return false
	}
	for _, seg := range segments {
		if !safeSkillSegmentRe.MatchString(seg) {
			return false
		}
	}
	return true
}

// resolveSkillFile safely determines the absolute path to SKILL.md for a given
// skillName, supporting direct relative paths, short names, and indexed metadata.
func resolveSkillFile(skillsDir, skillName string, skills []SkillMetadata) (string, error) {
	if !isValidSkillName(skillName) {
		return "", fmt.Errorf("invalid skill name '%s': must be a valid skill directory name or relative subpath without traversal", skillName)
	}

	cleanBase := filepath.Clean(skillsDir)
	baseWithSep := cleanBase + string(filepath.Separator)

	// 1. Direct candidate path
	candidate := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(skillName), "SKILL.md"))
	if !strings.HasPrefix(candidate, baseWithSep) {
		return "", fmt.Errorf("invalid skill path '%s': attempted traversal outside skills directory", skillName)
	}
	if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
		return candidate, nil
	}

	// 2. Lookup in indexed skills: match by relative subpath, Name, or directory base
	for _, sk := range skills {
		rel, err := filepath.Rel(cleanBase, filepath.Dir(sk.Path))
		if err == nil {
			if strings.EqualFold(filepath.ToSlash(rel), skillName) {
				return sk.Path, nil
			}
		}
		if strings.EqualFold(sk.Name, skillName) {
			return sk.Path, nil
		}
		if strings.EqualFold(filepath.Base(filepath.Dir(sk.Path)), skillName) {
			return sk.Path, nil
		}
	}

	return "", fmt.Errorf("skill '%s' not found", skillName)
}
// ParseSkillMetadata extracts frontmatter or fallback info from a SKILL.md file.
func ParseSkillMetadata(filePath string) (SkillMetadata, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return SkillMetadata{}, err
	}
	defer file.Close()

	meta := SkillMetadata{
		Name: filepath.Base(filepath.Dir(filePath)),
		Path: filePath,
	}

	scanner := bufio.NewScanner(file)
	inFrontmatter := false
	frontmatterChecked := false
	var bodySnippet strings.Builder

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if !frontmatterChecked {
			if line == "---" {
				inFrontmatter = true
				frontmatterChecked = true
				continue
			} else if line != "" {
				frontmatterChecked = true
			}
		}

		if inFrontmatter {
			if line == "---" {
				inFrontmatter = false
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				k := strings.TrimSpace(parts[0])
				v := strings.TrimSpace(parts[1])
				v = strings.Trim(v, `"'`)

				switch strings.ToLower(k) {
				case "name":
					meta.Name = v
				case "description":
					meta.Description = v
				case "sources":
					meta.Sources = v
				case "report_count":
					if count, err := strconv.Atoi(v); err == nil {
						meta.ReportCount = count
					}
				}
			}
		} else {
			if meta.Description == "" && line != "" && !strings.HasPrefix(line, "#") {
				if bodySnippet.Len() < 200 {
					bodySnippet.WriteString(line + " ")
				}
			}
		}
	}

	if meta.Description == "" && bodySnippet.Len() > 0 {
		meta.Description = strings.TrimSpace(bodySnippet.String())
	}

	return meta, nil
}

// GetSkillsIndex scans the skills directory and caches all available playbooks,
// persisting to .cybermes/cache/index.json with mtime-based automatic invalidation.
func (s *Server) GetSkillsIndex(forceRefresh bool) ([]SkillMetadata, error) {
	cleanBase := filepath.Clean(s.cfg.SkillsDir)
	curFP := search.ComputeDirFingerprint(
		cleanBase,
		func(name, _ string) bool { return strings.HasPrefix(name, ".") },
		func(name string) bool { return name == "SKILL.md" },
	)

	s.skillsMu.RLock()
	if !forceRefresh && len(s.skillsCache) > 0 && s.skillsCacheFP == curFP {
		defer s.skillsMu.RUnlock()
		return s.skillsCache, nil
	}
	s.skillsMu.RUnlock()

	s.skillsMu.Lock()
	defer s.skillsMu.Unlock()

	if !forceRefresh && len(s.skillsCache) > 0 && s.skillsCacheFP == curFP {
		return s.skillsCache, nil
	}

	if !forceRefresh {
		if persisted := search.LoadPersistedIndex(s.cfg.RootDir); persisted != nil &&
			persisted.SkillsDir == cleanBase &&
			persisted.SkillsFP == curFP &&
			len(persisted.Skills) > 0 {
			var cachedSkills []SkillMetadata
			if err := json.Unmarshal(persisted.Skills, &cachedSkills); err == nil && len(cachedSkills) > 0 {
				s.skillsCache = cachedSkills
				s.skillsCacheFP = curFP
				return cachedSkills, nil
			}
		}
	}

	var results []SkillMetadata

	err := filepath.WalkDir(cleanBase, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if strings.HasPrefix(name, ".") && path != cleanBase {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "SKILL.md" {
			meta, err := ParseSkillMetadata(path)
			if err == nil {
				results = append(results, meta)
			}
		}
		return nil
	})
	if err != nil {
		if os.IsNotExist(err) {
			return []SkillMetadata{}, nil
		}
		return nil, fmt.Errorf("failed to read skills directory %s: %w", s.cfg.SkillsDir, err)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Name < results[j].Name
	})

	s.skillsCache = results
	s.skillsCacheFP = curFP

	if len(results) > 0 {
		if rawSkills, mErr := json.Marshal(results); mErr == nil {
			search.UpdatePersistedIndex(s.cfg.RootDir, func(idx *search.PersistedIndex) {
				idx.SkillsDir = cleanBase
				idx.SkillsFP = curFP
				idx.Skills = rawSkills
			})
		}
	}

	return results, nil
}

func (s *Server) registerSkillsTools() {
	listTool := mcp.NewTool(
		"cybermes_list_skills",
		mcp.WithDescription("List and filter the 200+ specialized offensive security playbooks in Cybermes (covering IDOR, BOLA, SSRF, JWT, Cloud, Active Directory, Race Conditions, Mobile, Smart Contracts, etc.)."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"filter",
			mcp.Description("Optional keyword or vulnerability type to filter skills (e.g. 'idor', 'jwt', 'auth', 'cloud', 'race', 'api', 'nextjs')."),
		),
		mcp.WithInteger(
			"limit",
			mcp.Description("Maximum number of skills to return per page (default: 30, max: 1000)."),
			mcp.DefaultNumber(30),
		),
		mcp.WithString(
			"cursor",
			mcp.Description("Optional opaque pagination cursor (zero-based offset string returned as next_cursor by a previous page)."),
		),
		mcp.WithInteger(
			"offset",
			mcp.Description("Optional zero-based starting offset (ignored if cursor is provided)."),
			mcp.DefaultNumber(0),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default readable table) or 'json' (structured array)."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	getTool := mcp.NewTool(
		"cybermes_get_skill",
		mcp.WithDescription("Retrieve the complete Markdown playbook and step-by-step SOP for a specific Cybermes security skill."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"skill_name",
			mcp.Required(),
			mcp.Description("Exact name or directory name of the skill (e.g. 'hunt-idor', 'jwt-oauth-token-attacks', '401-403-bypass-techniques', 'hunt-ssrf', 'api-recon-and-docs')."),
		),
		mcp.WithString(
			"section",
			mcp.Description("Optional heading filter to extract only a specific section (e.g. 'Crown Jewel Targets', 'Attack Vectors', 'Checklist')."),
		),
	)

	s.mcpServer.AddTool(listTool, s.handleListSkills)
	s.mcpServer.AddTool(getTool, s.handleGetSkill)
}

func (s *Server) handleListSkills(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	filter := strings.ToLower(strings.TrimSpace(request.GetString("filter", "")))
	limit := request.GetInt("limit", 30)
	if limit <= 0 {
		limit = 30
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := request.GetInt("offset", 0)
	if cursorStr := strings.TrimSpace(request.GetString("cursor", "")); cursorStr != "" {
		if parsed, err := strconv.Atoi(cursorStr); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	if offset < 0 {
		offset = 0
	}
	format := request.GetString("format", "markdown")

	skills, err := s.GetSkillsIndex(false)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to load skills: %v", err)), nil
	}

	var nameMatches []SkillMetadata
	var otherMatches []SkillMetadata
	for _, sk := range skills {
		if filter == "" {
			nameMatches = append(nameMatches, sk)
			continue
		}
		if strings.Contains(strings.ToLower(sk.Name), filter) {
			nameMatches = append(nameMatches, sk)
		} else if strings.Contains(strings.ToLower(sk.Description), filter) ||
			strings.Contains(strings.ToLower(sk.Sources), filter) {
			otherMatches = append(otherMatches, sk)
		}
	}

	allMatched := append(nameMatches, otherMatches...)
	totalMatched := len(allMatched)

	var page []SkillMetadata
	if offset < totalMatched {
		end := offset + limit
		if end > totalMatched {
			end = totalMatched
		}
		page = allMatched[offset:end]
	} else {
		page = []SkillMetadata{}
	}

	nextCursor := ""
	if offset+len(page) < totalMatched {
		nextCursor = strconv.Itoa(offset + len(page))
	}

	if totalMatched == 0 {
		return mcp.NewToolResultText(fmt.Sprintf("🔍 No skills found matching filter '%s'. Total available skills: %d.", filter, len(skills))), nil
	}

	if format == "json" {
		out := map[string]any{
			"filter":        filter,
			"total_skills":  len(skills),
			"matched_count": totalMatched,
			"offset":        offset,
			"returned":      len(page),
			"next_cursor":   nextCursor,
			"skills":        page,
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### 🛡️ Cybermes Offensive Skills Library (Showing %d of %d matched; %d total)\n\n", len(page), totalMatched, len(skills)))
	sb.WriteString("| Skill Name | Reports / Evidence | Description |\n")
	sb.WriteString("| :--- | :--- | :--- |\n")

	for _, m := range page {
		repInfo := "-"
		if m.ReportCount > 0 {
			repInfo = fmt.Sprintf("📊 %d BB reports", m.ReportCount)
		}
		desc := strings.ReplaceAll(m.Description, "|", "\\|")
		sb.WriteString(fmt.Sprintf("| **`%s`** | %s | %s |\n", m.Name, repInfo, desc))
	}

	if nextCursor != "" {
		sb.WriteString(fmt.Sprintf("\n📄 *More skills available — pass `cursor: %q` to fetch the next page.*\n", nextCursor))
	}
	sb.WriteString("\n💡 *Tip: Call `cybermes_get_skill(skill_name=\"<name>\")` or read `skills://<name>` to view the full playbook.*")
	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleGetSkill(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	skillName, err := request.RequireString("skill_name")
	if err != nil || strings.TrimSpace(skillName) == "" {
		return mcp.NewToolResultError("Missing required parameter: 'skill_name'"), nil
	}

	skillName = strings.TrimSpace(skillName)
	sectionFilter := strings.ToLower(strings.TrimSpace(request.GetString("section", "")))

	skills, _ := s.GetSkillsIndex(false)
	skillPath, err := resolveSkillFile(s.cfg.SkillsDir, skillName, skills)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("%v. Use `cybermes_list_skills` to search available playbooks.", err)), nil
	}

	contentBytes, err := os.ReadFile(skillPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to read skill file: %v", err)), nil
	}

	fullContent := string(contentBytes)

	if sectionFilter != "" {
		extracted := extractMarkdownSection(fullContent, sectionFilter)
		if extracted != "" {
			return mcp.NewToolResultText(fmt.Sprintf("### 📖 Skill: `%s` > `%s`\n\n%s", skillName, sectionFilter, extracted)), nil
		}
	}

	return mcp.NewToolResultText(fullContent), nil
}

func extractMarkdownSection(content, sectionQuery string) string {
	lines := strings.Split(content, "\n")
	var sectionContent strings.Builder
	capturing := false
	captureLevel := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			level := 0
			for _, r := range trimmed {
				if r == '#' {
					level++
				} else {
					break
				}
			}
			headingTitle := strings.TrimSpace(trimmed[level:])

			if capturing {
				if level <= captureLevel {
					break
				}
			} else if strings.Contains(strings.ToLower(headingTitle), sectionQuery) {
				capturing = true
				captureLevel = level
			}
		}

		if capturing {
			sectionContent.WriteString(line + "\n")
		}
	}

	return strings.TrimSpace(sectionContent.String())
}

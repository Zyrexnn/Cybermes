package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cybermes/pkg/scope"
	"github.com/mark3labs/mcp-go/mcp"
)

func sanitizeSlug(input string) string {
	return scope.SanitizeSlug(input)
}

func (s *Server) resolveSlug(explicitSlug, defaultInput string) string {
	explicit := strings.TrimSpace(explicitSlug)
	if explicit != "" {
		return sanitizeSlug(explicit)
	}
	return sanitizeSlug(defaultInput)
}

func (s *Server) enforceScope(target, targetSlug string) *mcp.CallToolResult {
	cfg, _, err := scope.FindScopeConfig(s.cfg.RootDir, targetSlug)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Scope Guard Error: failed to load scope config: %v", err))
	}
	if cfg == nil {
		return mcp.NewToolResultError("Scope Guard Error: no scope config loaded")
	}
	val := scope.ValidateTarget(target, cfg)
	if !val.Allowed {
		return mcp.NewToolResultError(fmt.Sprintf("Scope Guard Violation: %s", val.Reason))
	}
	return nil
}

func normalizeRateLimit(requested, defaultVal, maxVal int) int {
	if requested <= 0 {
		return defaultVal
	}
	if maxVal > 0 && requested > maxVal {
		return maxVal
	}
	return requested
}

func parseCustomHeaders(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	headers := make(map[string]string)
	if strings.HasPrefix(raw, "{") {
		var jsonMap map[string]any
		if err := json.Unmarshal([]byte(raw), &jsonMap); err == nil {
			for k, v := range jsonMap {
				headers[k] = fmt.Sprintf("%v", v)
			}
			return headers
		}
	}

	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return headers
}

func getSeverityBadge(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "🔴 **CRITICAL**"
	case "high":
		return "🟠 **HIGH**"
	case "medium":
		return "🟡 **MEDIUM**"
	default:
		return "🔵 **LOW**"
	}
}

func resolvePathWithMissingTail(absPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(absPath)
	if err == nil {
		return resolved, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}

	var tail []string
	cur := absPath
	for {
		// Reject dangling symlinks: EvalSymlinks returns ENOENT when a symlink's
		// target does not exist, so check Lstat before treating cur as missing.
		if lfi, lErr := os.Lstat(cur); lErr == nil {
			if lfi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("dangling symlink rejected: %s", cur)
			}
		} else if !os.IsNotExist(lErr) {
			return "", lErr
		}

		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return "", err
		}
		tail = append([]string{base}, tail...)
		cur = parent
		resolvedParent, pErr := filepath.EvalSymlinks(cur)
		if pErr == nil {
			parts := append([]string{resolvedParent}, tail...)
			return filepath.Join(parts...), nil
		}
		if !os.IsNotExist(pErr) {
			return "", pErr
		}
	}
}

func isSafeSubpath(baseDir, targetPath string) bool {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return false
	}

	resolvedBase, err := resolvePathWithMissingTail(absBase)
	if err != nil {
		return false
	}
	resolvedTarget, err := resolvePathWithMissingTail(absTarget)
	if err != nil {
		return false
	}

	rel, err := filepath.Rel(resolvedBase, resolvedTarget)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

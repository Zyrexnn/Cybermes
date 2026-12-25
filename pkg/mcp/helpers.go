package mcp

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cybermes/pkg/httpguard"
	"cybermes/pkg/scope"
	"github.com/mark3labs/mcp-go/mcp"
)

var (
	rawFilenameSeq atomic.Uint64
	scopeAuditMu   sync.Mutex
)

func redactTargetForAudit(raw string) string {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.User = nil
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	if atIdx := strings.Index(s, "@"); atIdx >= 0 {
		s = s[atIdx+1:]
	}
	return s
}

func (s *Server) appendScopeAudit(targetSlug, target string, allowed bool, rule, reason string) {
	slug := sanitizeSlug(targetSlug)
	if slug == "" || s.cfg.RootDir == "" {
		return
	}
	reportsDir := s.cfg.ReportsDir
	if reportsDir == "" {
		reportsDir = filepath.Join(s.cfg.RootDir, "reports")
	}
	auditPath := filepath.Join(reportsDir, slug, "scope_audit.log")
	if !isSafeSubpath(reportsDir, auditPath) {
		return
	}

	decision := "BLOCKED"
	if allowed {
		decision = "ALLOWED"
	}
	safeTarget := redactTargetForAudit(target)
	safeRule := strings.ReplaceAll(strings.ReplaceAll(rule, "\n", " "), "\r", " ")
	safeReason := strings.ReplaceAll(strings.ReplaceAll(reason, "\n", " "), "\r", " ")
	if target != "" && safeTarget != target {
		safeReason = strings.ReplaceAll(safeReason, target, safeTarget)
	}
	line := fmt.Sprintf("%s | %s | target=%s | rule=%s | reason=%s\n",
		time.Now().UTC().Format(time.RFC3339), decision, safeTarget, safeRule, safeReason)

	scopeAuditMu.Lock()
	defer scopeAuditMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(auditPath), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func uniqueRawFilename(prefix, ext string) string {
	seq := rawFilenameSeq.Add(1)
	ext = strings.TrimPrefix(strings.TrimSpace(ext), ".")
	if ext == "" {
		ext = "txt"
	}
	return fmt.Sprintf("%s_%d_%d.%s", prefix, time.Now().UnixNano(), seq, ext)
}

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

func (s *Server) loadAndEnforceScope(target, targetSlug string) (*scope.ScopeConfig, *mcp.CallToolResult) {
	return s.loadAndEnforceRequestScope(target, targetSlug, "GET", "")
}

func (s *Server) loadAndEnforceRequestScope(target, targetSlug, method, action string) (*scope.ScopeConfig, *mcp.CallToolResult) {
	cfg, _, err := scope.FindScopeConfig(s.cfg.RootDir, targetSlug)
	if err != nil {
		s.appendScopeAudit(targetSlug, target, false, "scope_load_error", err.Error())
		return nil, mcp.NewToolResultError(fmt.Sprintf("Scope Guard Error: failed to load scope config: %v", err))
	}
	if cfg == nil {
		s.appendScopeAudit(targetSlug, target, false, "no_scope_config", "no scope config loaded")
		return nil, mcp.NewToolResultError("Scope Guard Error: no scope config loaded")
	}
	val := scope.ValidateRequest(target, method, action, cfg)
	s.appendScopeAudit(targetSlug, target, val.Allowed, val.MatchedBy, val.Reason)
	if !val.Allowed {
		return nil, mcp.NewToolResultError(fmt.Sprintf("Scope Guard Violation: %s", val.Reason))
	}
	return cfg, nil
}

func (s *Server) getSharedRateLimiter(targetSlug string, rateLimit int) *httpguard.RateLimiter {
	if rateLimit <= 0 {
		return httpguard.NewRateLimiter(0)
	}
	key := fmt.Sprintf("%s:%d", targetSlug, rateLimit)
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.rateLimiters == nil {
		s.rateLimiters = make(map[string]*httpguard.RateLimiter)
	}
	if rl, ok := s.rateLimiters[key]; ok {
		return rl
	}
	rl := httpguard.NewRateLimiter(rateLimit)
	s.rateLimiters[key] = rl
	return rl
}

func redactAuthSecret(msg, authHeaderVal, authTokenEnv string) string {
	if authHeaderVal == "" {
		return msg
	}
	redacted := "[REDACTED]"
	if authTokenEnv != "" {
		redacted = "[REDACTED:" + authTokenEnv + "]"
	}
	msg = strings.ReplaceAll(msg, authHeaderVal, redacted)
	if parts := strings.SplitN(authHeaderVal, " ", 2); len(parts) == 2 && parts[1] != "" {
		msg = strings.ReplaceAll(msg, parts[1], redacted)
	}
	return msg
}

func (s *Server) newHTTPGuard(cfg *scope.ScopeConfig, targetSlug, action string, rateLimit int, followRedirects bool) *httpguard.Guard {
	return &httpguard.Guard{
		Scope:           cfg,
		TargetSlug:      targetSlug,
		Action:          action,
		Budget:          s.budget,
		Rate:            s.getSharedRateLimiter(targetSlug, rateLimit),
		FollowRedirects: followRedirects,
		Audit: func(target string, allowed bool, rule, reason string) {
			s.appendScopeAudit(targetSlug, target, allowed, rule, reason)
		},
	}
}

func (s *Server) enforceScope(target, targetSlug string) *mcp.CallToolResult {
	_, errRes := s.loadAndEnforceScope(target, targetSlug)
	return errRes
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

// resolveConfinedRelPath validates that userPath stays strictly within baseDir
// without path traversal or symlink escape (verified via Go 1.26 os.OpenRoot).
// It returns the cleaned slash-normalized relative path inside baseDir and the
// full path joined with baseDir.
func resolveConfinedRelPath(baseDir, userPath string) (string, string, error) {
	raw := strings.TrimSpace(userPath)
	if raw == "" {
		return "", "", fmt.Errorf("path is required")
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", "", fmt.Errorf("invalid base directory: %w", err)
	}

	var relPath string
	if filepath.IsAbs(raw) {
		rel, rErr := filepath.Rel(absBase, raw)
		if rErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", "", fmt.Errorf("access denied: absolute path %q is outside workspace root", userPath)
		}
		relPath = rel
	} else {
		relPath = filepath.Clean(raw)
	}

	slashRel := filepath.ToSlash(relPath)
	if slashRel == "" || slashRel == "." || slashRel == ".." || strings.HasPrefix(slashRel, "../") || strings.HasPrefix(slashRel, "/") {
		return "", "", fmt.Errorf("access denied: path %q escapes workspace root", userPath)
	}

	// Verify confinement with os.OpenRoot (blocks symlink escapes at OS level)
	root, err := os.OpenRoot(absBase)
	if err != nil {
		return "", "", fmt.Errorf("failed to open root directory: %w", err)
	}
	defer root.Close()

	if _, err := root.Stat(slashRel); err != nil {
		return "", "", fmt.Errorf("access denied or path not found (%q): %w", userPath, err)
	}

	absTarget := filepath.Join(absBase, filepath.FromSlash(slashRel))
	if !isSafeSubpath(absBase, absTarget) {
		return "", "", fmt.Errorf("access denied: path %q escapes root via symlink", userPath)
	}
	return slashRel, absTarget, nil
}

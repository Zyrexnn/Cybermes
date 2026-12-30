package mcp

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"cybermes/pkg/provenance"
)

// saveReconJSON writes v as pretty JSON to recon/<slug>/<name> (0600) with a signed
// provenance manifest, returning the workspace-relative path or "" on failure.
func (s *Server) saveReconJSON(targetSlug, name, tool, targetURL string, elapsedMs int64, v any) string {
	if targetSlug == "" {
		return ""
	}
	rel := filepath.ToSlash(filepath.Join("recon", targetSlug, name))
	abs := filepath.Join(s.cfg.RootDir, filepath.FromSlash(rel))
	if !isSafeSubpath(filepath.Join(s.cfg.RootDir, "recon"), abs) {
		return ""
	}
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
		return ""
	}
	if err := os.WriteFile(abs, encoded, 0600); err != nil {
		return ""
	}
	_ = os.Chmod(abs, 0600)
	if err := provenance.WriteManifest(s.cfg.RootDir, rel, provenance.Manifest{
		Tool:       tool,
		TargetSlug: targetSlug,
		TargetURL:  targetURL,
		ElapsedMs:  elapsedMs,
	}); err != nil {
		return ""
	}
	return rel
}

// parseHTTPURL validates that raw is an absolute http(s) URL.
func parseHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid http/https url %q", raw)
	}
	return u, nil
}

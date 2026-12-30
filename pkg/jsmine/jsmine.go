// Package jsmine extracts API endpoints, leaked secrets and source map references
// from JavaScript bundles, and unpacks exposed source maps to their original sources.
package jsmine

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"cybermes/pkg/secrets"
)

// maxBundleBytes caps how much of a bundle is parsed so a hostile file cannot
// exhaust memory. Short path: raise it only if legitimate bundles exceed this.
const maxBundleBytes = 8 * 1024 * 1024

// ErrBundleTooLarge is returned when input exceeds maxBundleBytes.
var ErrBundleTooLarge = fmt.Errorf("jsmine: bundle exceeds %d bytes", maxBundleBytes)

type Endpoint struct {
	Path   string `json:"path"`
	AbsURL string `json:"abs_url,omitempty"`
	Line   int    `json:"line"`
}

type SourceMap struct {
	SourceURL      string            `json:"source_url"`
	Sources        []string          `json:"sources"`
	SourcesContent []string          `json:"sources_content,omitempty"`
	Secrets        []secrets.Finding `json:"secrets,omitempty"`
}

type Result struct {
	Source     string            `json:"source"`
	Endpoints  []Endpoint        `json:"endpoints"`
	Secrets    []secrets.Finding `json:"secrets"`
	SourceMaps []string          `json:"source_maps"`
}

var (
	// String literals that look like an API path (not a static asset).
	pathLiteral = regexp.MustCompile(`["'\x60](/[A-Za-z0-9_\-./{}:$\[\]]+)["'\x60]`)
	// Static asset extensions are never API endpoints.
	staticExt = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|mp4|webm|txt|map)$`)
	// Template/interpolation noise: {{x}}, ${x}, <id>
	placeholder = regexp.MustCompile(`\{\{.*?\}\}|\$\{.*?\}|<[^>]+>`)
	// //# sourceMappingURL=<ref>
	sourceMapRef = regexp.MustCompile(`(?i)sourceMappingURL=([^\s*]+)`)
)

// Mine extracts endpoints, secrets and sourceMappingURL references from one bundle.
// sourceURL is the bundle's own URL, used to turn relative references absolute.
func Mine(data []byte, sourceURL string) (*Result, error) {
	if len(data) > maxBundleBytes {
		return nil, ErrBundleTooLarge
	}
	src := string(data)
	res := &Result{Source: sourceURL}

	seenPath := make(map[string]bool)
	for i, line := range strings.Split(src, "\n") {
		for _, m := range pathLiteral.FindAllStringSubmatch(line, -1) {
			p := m[1]
			if staticExt.MatchString(p) || placeholder.MatchString(p) || len(p) < 3 {
				continue
			}
			if seenPath[p] {
				continue
			}
			seenPath[p] = true
			res.Endpoints = append(res.Endpoints, Endpoint{Path: p, AbsURL: resolveRef(sourceURL, p), Line: i + 1})
		}
	}

	res.Secrets = secrets.ScanText(src, sourceURL)

	seenMap := make(map[string]bool)
	for _, m := range sourceMapRef.FindAllStringSubmatch(src, -1) {
		ref := strings.TrimSpace(m[1])
		if ref == "" || seenMap[ref] {
			continue
		}
		seenMap[ref] = true
		res.SourceMaps = append(res.SourceMaps, resolveRef(sourceURL, ref))
	}
	return res, nil
}

// MineFile reads a local bundle from disk and mines it.
func MineFile(filePath, sourceURL string) (*Result, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	return Mine(data, sourceURL)
}

// ParseSourceMap decodes an exposed .map file and scans its embedded original
// source for secrets, which are the real prize of a source map disclosure.
func ParseSourceMap(data []byte) (*SourceMap, error) {
	var raw struct {
		Version        int      `json:"version"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("jsmine: invalid source map: %w", err)
	}
	sm := &SourceMap{Sources: raw.Sources, SourcesContent: raw.SourcesContent}
	for i, content := range raw.SourcesContent {
		name := fmt.Sprintf("sourcesContent[%d]", i)
		if i < len(raw.Sources) {
			name = raw.Sources[i]
		}
		sm.Secrets = append(sm.Secrets, secrets.ScanText(content, name)...)
	}
	return sm, nil
}

func resolveRef(base, ref string) string {
	if base == "" || ref == "" {
		return ""
	}
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return b.ResolveReference(r).String()
}

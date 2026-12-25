package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var findingIndexMu sync.Mutex

const findingIndexFile = ".finding_index.json"

var knownHTTPMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

var (
	wsCollapseRe = regexp.MustCompile(`\s+`)
	cweDigitsRe  = regexp.MustCompile(`^(\d{1,5})$`)
	cweFullRe    = regexp.MustCompile(`(?i)^cwe-(\d{1,5})$`)
)

// normalizeKeyPart lowercases, trims, and collapses inner whitespace so that
// semantically identical titles/endpoints map to the same dedup key despite
// trivial agent formatting differences.
func normalizeKeyPart(s string) string {
	return wsCollapseRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), " ")
}

// FindingKey builds a stable deduplication identity for a finding from its
// title and endpoint.
func FindingKey(title, endpoint string) string {
	return normalizeKeyPart(title) + "|" + normalizeKeyPart(endpoint)
}

// ExtractMethodAndEndpoint separates an optional HTTP method prefix (e.g. "POST /api/items")
// from an endpoint string.
func ExtractMethodAndEndpoint(method, endpoint string) (string, string) {
	m := strings.ToUpper(strings.TrimSpace(method))
	ep := strings.TrimSpace(endpoint)
	fields := strings.Fields(ep)
	if len(fields) >= 2 && knownHTTPMethods[strings.ToUpper(fields[0])] {
		if m == "" {
			m = strings.ToUpper(fields[0])
		}
		ep = strings.TrimSpace(strings.TrimPrefix(ep, fields[0]))
	}
	return m, ep
}

// FindingFingerprint computes a SHA-256 hex digest from UPPER(method), normalized endpoint path,
// and alphabetically sorted query parameter names (ignoring param values).
func FindingFingerprint(method, endpoint string) string {
	return FindingFingerprintWithClass(method, endpoint, "")
}

// FindingFingerprintWithClass computes a SHA-256 hex digest including optional vuln_class
// so distinct vulnerability classes on the same endpoint (e.g. POST /graphql) are not merged.
func FindingFingerprintWithClass(method, endpoint, vulnClass string) string {
	m, ep := ExtractMethodAndEndpoint(method, endpoint)

	normPath := ""
	var paramNames []string

	parseInput := ep
	if !strings.HasPrefix(parseInput, "/") && !strings.Contains(parseInput, "://") {
		parseInput = "http://" + parseInput
	}

	if u, err := url.Parse(parseInput); err == nil {
		rawPath := u.Path
		if rawPath == "" {
			rawPath = "/"
		}
		cleaned := path.Clean("/" + strings.TrimSpace(rawPath))
		if len(cleaned) > 1 {
			cleaned = strings.TrimSuffix(cleaned, "/")
		}
		normPath = strings.ToLower(cleaned)

		if u.RawQuery != "" {
			seen := make(map[string]struct{})
			for k := range u.Query() {
				lk := strings.ToLower(strings.TrimSpace(k))
				if lk != "" {
					if _, ok := seen[lk]; !ok {
						seen[lk] = struct{}{}
						paramNames = append(paramNames, lk)
					}
				}
			}
			sort.Strings(paramNames)
		}
	} else {
		normPath = normalizeKeyPart(ep)
	}

	vc := normalizeKeyPart(vulnClass)
	canonical := m + "|" + normPath + "|" + strings.Join(paramNames, ",")
	if vc != "" {
		canonical += "|" + vc
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// LoadFindingIndex reads .finding_index.json (fingerprint -> filename) from findingsDir.
func LoadFindingIndex(findingsDir string) (map[string]string, error) {
	idxPath := filepath.Join(findingsDir, findingIndexFile)
	data, err := os.ReadFile(idxPath)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]string), nil
		}
		return nil, err
	}
	idx := make(map[string]string)
	if err := json.Unmarshal(data, &idx); err != nil {
		// Corrupted index recovers cleanly as empty map
		return make(map[string]string), nil
	}
	return idx, nil
}

// SaveFindingIndex atomically persists the fingerprint index to .finding_index.json in findingsDir.
func SaveFindingIndex(findingsDir string, idx map[string]string) error {
	findingIndexMu.Lock()
	defer findingIndexMu.Unlock()
	return saveFindingIndexLocked(findingsDir, idx)
}

func saveFindingIndexLocked(findingsDir string, idx map[string]string) error {
	if idx == nil {
		idx = make(map[string]string)
	}
	if err := os.MkdirAll(findingsDir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(findingsDir, findingIndexFile), data, 0644)
}

// FindDuplicateByFingerprint checks .finding_index.json first for an O(1) match,
// falling back to scanning markdown files in findingsDir and refreshing the index.
func FindDuplicateByFingerprint(findingsDir, method, endpoint string) (string, error) {
	return FindDuplicateByFingerprintWithClass(findingsDir, method, endpoint, "")
}

// FindDuplicateByFingerprintWithClass checks for a duplicate finding incorporating vuln_class.
func FindDuplicateByFingerprintWithClass(findingsDir, method, endpoint, vulnClass string) (string, error) {
	findingIndexMu.Lock()
	defer findingIndexMu.Unlock()

	wantFP := FindingFingerprintWithClass(method, endpoint, vulnClass)
	idx, err := LoadFindingIndex(findingsDir)
	if err != nil {
		return "", err
	}
	dirty := false
	if fname, ok := idx[wantFP]; ok && fname != "" {
		candidate := filepath.Join(findingsDir, filepath.Base(fname))
		if _, statErr := os.Stat(candidate); statErr == nil {
			return candidate, nil
		}
		delete(idx, wantFP)
		dirty = true
	}

	entries, err := os.ReadDir(findingsDir)
	if err != nil {
		if os.IsNotExist(err) {
			if dirty {
				_ = saveFindingIndexLocked(findingsDir, idx)
			}
			return "", nil
		}
		return "", err
	}

	matchedPath := ""
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !strings.HasSuffix(name, ".md") || name == "summary.md" || name == "readme.md" {
			continue
		}
		fullPath := filepath.Join(findingsDir, e.Name())
		meta, parseErr := ParseFindingFile(fullPath)
		if parseErr != nil {
			continue
		}
		fp := FindingFingerprintWithClass(meta.Method, meta.Endpoint, meta.VulnClass)
		if idx[fp] != e.Name() {
			idx[fp] = e.Name()
			dirty = true
		}
		if fp == wantFP && matchedPath == "" {
			matchedPath = fullPath
		}
	}

	if dirty {
		_ = saveFindingIndexLocked(findingsDir, idx)
	}
	return matchedPath, nil
}

// FindDuplicateFinding scans findingsDir for an already-recorded finding with
// the same title+endpoint key. It returns the existing file path, or "" when
// no duplicate exists.
func FindDuplicateFinding(findingsDir, title, endpoint string) (string, error) {
	want := FindingKey(title, endpoint)
	entries, err := os.ReadDir(findingsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !strings.HasSuffix(name, ".md") || name == "summary.md" || name == "readme.md" {
			continue
		}
		meta, err := ParseFindingFile(filepath.Join(findingsDir, e.Name()))
		if err != nil {
			continue
		}
		if FindingKey(meta.Title, meta.Endpoint) == want {
			return filepath.Join(findingsDir, e.Name()), nil
		}
	}
	return "", nil
}

// ValidateCVSSScore checks a CVSS v3.x base score string ("0.0"–"10.0") and
// returns it in canonical one-decimal form. Empty input yields "" (omitted).
func ValidateCVSSScore(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "n/a") || s == "-" {
		return "", nil
	}
	// Accept an optional trailing "(Label)" suffix as produced by some templates.
	if i := strings.Index(s, "("); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 10 {
		return "", fmt.Errorf("invalid CVSS score %q: must be a number between 0.0 and 10.0", raw)
	}
	return strconv.FormatFloat(v, 'f', 1, 64), nil
}

// NormalizeCWE canonicalizes a CWE reference ("79", "cwe-79", "CWE-79") to
// "CWE-79". Empty input yields "" (omitted).
func NormalizeCWE(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "n/a") || s == "-" {
		return "", nil
	}
	if m := cweFullRe.FindStringSubmatch(s); len(m) == 2 {
		return "CWE-" + stripLeadingZeros(m[1]), nil
	}
	if m := cweDigitsRe.FindStringSubmatch(s); len(m) == 2 {
		return "CWE-" + stripLeadingZeros(m[1]), nil
	}
	return "", fmt.Errorf("invalid CWE reference %q: expected 'CWE-<digits>' (e.g. 'CWE-79')", raw)
}

func stripLeadingZeros(digits string) string {
	stripped := strings.TrimLeft(digits, "0")
	if stripped == "" {
		return "0"
	}
	return stripped
}

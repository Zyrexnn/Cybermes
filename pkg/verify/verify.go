package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EvidenceRequest describes a claim to be verified against a stored local artifact.
type EvidenceRequest struct {
	ArtifactPath    string   `json:"artifact_path"`
	ExpectedSHA256  string   `json:"expected_sha256,omitempty"`
	Quotes          []string `json:"quotes"`
	HasDifferential bool     `json:"has_differential,omitempty"`
}

// VerifyResult is the deterministic verdict returned by VerifyArtifact.
type VerifyResult struct {
	Verified       bool     `json:"verified"`
	PoELevel       int      `json:"poe_level"`
	Status         string   `json:"status"`
	ArtifactPath   string   `json:"artifact_path,omitempty"`
	ArtifactSHA256 string   `json:"artifact_sha256,omitempty"`
	MatchedQuotes  []string `json:"matched_quotes"`
	MissingQuotes  []string `json:"missing_quotes"`
	Reason         string   `json:"reason"`
}

const maxVerifyFileSize = 16 * 1024 * 1024 // 16 MB safety cap

var genericQuotes = map[string]struct{}{
	"http 200":                  {},
	"http/1.1 200":              {},
	"http/1.1 200 ok":           {},
	"http/1.0 200":              {},
	"http/1.0 200 ok":           {},
	"http/2 200":                {},
	"http/2.0 200":              {},
	"200 ok":                    {},
	"not found":                 {},
	"404 not found":             {},
	"403 forbidden":             {},
	"401 unauthorized":          {},
	"500 internal server error": {},
	"content-type":              {},
	"text/html":                 {},
	"application/json":          {},
	"--- response ---":          {},
	"connection: close":         {},
}

// IsSpecificQuote returns true when a quote has sufficient length (>=8 trimmed chars)
// and is not a generic HTTP boilerplate string.
func IsSpecificQuote(q string) bool {
	trimmed := strings.TrimSpace(q)
	if len([]rune(trimmed)) < 8 {
		return false
	}
	if _, generic := genericQuotes[strings.ToLower(trimmed)]; generic {
		return false
	}
	return true
}

// HasRawHTTPStructure returns true if artifact content contains raw HTTP request/response markers.
func HasRawHTTPStructure(content string) bool {
	hasResponse := strings.Contains(content, "HTTP/1.") || strings.Contains(content, "HTTP/2")
	if !hasResponse {
		return false
	}
	if strings.Contains(content, "--- RESPONSE ---") {
		return true
	}
	for _, method := range []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS "} {
		if strings.Contains(content, method) && strings.Contains(content, "Host:") {
			return true
		}
	}
	return false
}

// VerifyArtifact validates that ArtifactPath resides safely under baseDir/recon or baseDir/reports,
// matches ExpectedSHA256 (if supplied), and contains the specific Quotes to determine PoE 0-4.
func VerifyArtifact(baseDir string, req EvidenceRequest) (*VerifyResult, error) {
	rawPath := strings.TrimSpace(req.ArtifactPath)
	if rawPath == "" {
		return &VerifyResult{
			Verified:      false,
			PoELevel:      0,
			Status:        "unverified",
			MatchedQuotes: []string{},
			MissingQuotes: nonNilSlice(req.Quotes),
			Reason:        "no artifact_path provided",
		}, nil
	}
	if filepath.IsAbs(rawPath) {
		return nil, fmt.Errorf("artifact_path must be relative to workspace root (under recon/ or reports/)")
	}

	cleanRel := filepath.Clean(rawPath)
	absPath := filepath.Join(baseDir, cleanRel)

	reconBase := filepath.Join(baseDir, "recon")
	reportsBase := filepath.Join(baseDir, "reports")
	if !isSafeSubpath(reconBase, absPath) && !isSafeSubpath(reportsBase, absPath) {
		return nil, fmt.Errorf("access denied: artifact_path %q must reside under recon/ or reports/ without symlink escape", rawPath)
	}

	fi, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("artifact not accessible: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact_path %q must point to a regular file", rawPath)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open artifact: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxVerifyFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read artifact: %w", err)
	}
	if len(data) > maxVerifyFileSize {
		return nil, fmt.Errorf("artifact exceeds maximum verification size (%d bytes)", maxVerifyFileSize)
	}

	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])

	expectedSHA := strings.TrimSpace(req.ExpectedSHA256)
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, actualSHA) {
		return &VerifyResult{
			Verified:       false,
			PoELevel:       0,
			Status:         "hash_mismatch",
			ArtifactPath:   filepath.ToSlash(cleanRel),
			ArtifactSHA256: actualSHA,
			MatchedQuotes:  []string{},
			MissingQuotes:  nonNilSlice(req.Quotes),
			Reason:         fmt.Sprintf("SHA-256 mismatch: expected %s, got %s", expectedSHA, actualSHA),
		}, nil
	}

	content := string(data)
	// When an HTTP raw artifact has a response separator, match evidence quotes
	// strictly against the server response section so client-controlled request
	// headers/body cannot forge server-side proof.
	matchScope := content
	if idx := strings.Index(content, "--- RESPONSE ---"); idx >= 0 {
		matchScope = content[idx+len("--- RESPONSE ---"):]
	}

	matched := make([]string, 0, len(req.Quotes))
	missing := make([]string, 0)
	rejectedGeneric := 0

	for _, q := range req.Quotes {
		trimmed := strings.TrimSpace(q)
		if trimmed == "" {
			continue
		}
		if !IsSpecificQuote(trimmed) {
			rejectedGeneric++
			missing = append(missing, q)
			continue
		}
		if strings.Contains(matchScope, q) || strings.Contains(matchScope, trimmed) {
			matched = append(matched, q)
		} else {
			missing = append(missing, q)
		}
	}

	res := &VerifyResult{
		ArtifactPath:   filepath.ToSlash(cleanRel),
		ArtifactSHA256: actualSHA,
		MatchedQuotes:  matched,
		MissingQuotes:  missing,
	}

	if len(matched) == 0 {
		res.Verified = false
		res.PoELevel = 1
		res.Status = "unverified"
		if rejectedGeneric > 0 {
			res.Reason = "all provided quotes were too short (<8 chars) or generic boilerplate"
		} else if len(req.Quotes) == 0 {
			res.Reason = "artifact exists and hash matches, but no specific evidence quotes were provided"
		} else {
			res.Reason = "none of the provided specific quotes matched the artifact"
		}
		return res, nil
	}

	// At least one specific quote matched + hash verified
	if len(missing) > 0 || !HasRawHTTPStructure(content) {
		res.Verified = true
		res.PoELevel = 2
		res.Status = "partially_verified"
		if len(missing) > 0 {
			res.Reason = fmt.Sprintf("matched %d/%d quotes on artifact", len(matched), len(matched)+len(missing))
		} else {
			res.Reason = "all quotes matched on artifact (non-HTTP or partial raw capture)"
		}
		return res, nil
	}

	// All specific quotes matched AND artifact has raw HTTP request/response structure
	res.Verified = true
	if req.HasDifferential {
		res.PoELevel = 4
		res.Status = "verified_differential"
		res.Reason = "all specific quotes verified on raw HTTP artifact with differential proof"
	} else {
		res.PoELevel = 3
		res.Status = "verified"
		res.Reason = "all specific quotes verified on raw HTTP request/response artifact"
	}
	return res, nil
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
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

package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"cybermes/pkg/provenance"
)

// EvidenceRequest describes a claim to be verified against a stored local artifact.
type EvidenceRequest struct {
	ArtifactPath      string   `json:"artifact_path"`
	ExpectedSHA256    string   `json:"expected_sha256,omitempty"`
	Quotes            []string `json:"quotes"`
	BaselineArtifact  string   `json:"baseline_artifact,omitempty"`
	ProbeArtifact     string   `json:"probe_artifact,omitempty"`
	TargetSlug        string   `json:"target_slug,omitempty"`
	TimingThresholdMs int64    `json:"timing_threshold_ms,omitempty"`
	IgnoreHeaders     []string `json:"ignore_headers,omitempty"`
}

// CompareOptions configures server-side differential artifact comparison.
type CompareOptions struct {
	TargetSlug        string
	TimingThresholdMs int64
	IgnoreHeaders     []string
}

// CompareResult holds the server-computed differential analysis between two provenanced captures.
type CompareResult struct {
	Verdict          string   `json:"verdict"` // differential:status|content|timing|idempotent
	BaselinePath     string   `json:"baseline_path"`
	ProbePath        string   `json:"probe_path"`
	StatusBaseline   int      `json:"status_baseline"`
	StatusProbe      int      `json:"status_probe"`
	BodyHashBaseline string   `json:"body_hash_baseline"`
	BodyHashProbe    string   `json:"body_hash_probe"`
	TimingDeltaMs    int64    `json:"timing_delta_ms"`
	ChangedHeaders   []string `json:"changed_headers,omitempty"`
	VerdictSHA256    string   `json:"verdict_sha256"`
	Summary          string   `json:"summary"`
}

// VerifyResult is the deterministic verdict returned by VerifyArtifact.
type VerifyResult struct {
	Verified       bool           `json:"verified"`
	PoELevel       int            `json:"poe_level"`
	Status         string         `json:"status"`
	ArtifactPath   string         `json:"artifact_path,omitempty"`
	ArtifactSHA256 string         `json:"artifact_sha256,omitempty"`
	MatchedQuotes  []string       `json:"matched_quotes"`
	MissingQuotes  []string       `json:"missing_quotes"`
	Compare        *CompareResult `json:"compare,omitempty"`
	Reason         string         `json:"reason"`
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

func readSafeReconArtifact(baseDir, rawPath, targetSlug string) (string, []byte, error) {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return "", nil, fmt.Errorf("artifact_path is required")
	}
	if filepath.IsAbs(rawPath) || strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, `\`) {
		return "", nil, fmt.Errorf("artifact_path must be relative to workspace root (under recon/)")
	}

	cleanRel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rawPath)))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", nil, fmt.Errorf("access denied: artifact_path %q escapes workspace root", rawPath)
	}
	if !strings.HasPrefix(cleanRel, "recon/") {
		return "", nil, fmt.Errorf("access denied: artifact_path %q must reside under recon/ (free-form notes under reports/ cannot be used as proof)", rawPath)
	}
	if strings.TrimSpace(targetSlug) != "" {
		expectedPrefix := "recon/" + strings.TrimSpace(targetSlug) + "/"
		if !strings.HasPrefix(cleanRel, expectedPrefix) {
			return "", nil, fmt.Errorf("access denied: artifact_path %q does not belong to target_slug %q (must be under %s)", rawPath, targetSlug, expectedPrefix)
		}
	}

	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return "", nil, fmt.Errorf("open workspace root: %w", err)
	}
	defer root.Close()

	f, err := root.Open(cleanRel)
	if err != nil {
		return "", nil, fmt.Errorf("artifact not accessible: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("artifact stat failed: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", nil, fmt.Errorf("artifact_path %q must point to a regular file", rawPath)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxVerifyFileSize+1))
	if err != nil {
		return "", nil, fmt.Errorf("failed to read artifact: %w", err)
	}
	if len(data) > maxVerifyFileSize {
		return "", nil, fmt.Errorf("artifact exceeds maximum verification size (%d bytes)", maxVerifyFileSize)
	}
	return cleanRel, data, nil
}

// VerifyArtifact validates that ArtifactPath resides safely under baseDir/recon,
// has a valid server-signed provenance manifest, matches ExpectedSHA256 (if supplied),
// and contains specific Quotes to determine PoE 0-4.
// PoE 4 is awarded ONLY when server-computed CompareArtifacts proves a real differential.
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

	cleanRel, data, err := readSafeReconArtifact(baseDir, rawPath, req.TargetSlug)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])

	expectedSHA := strings.TrimSpace(req.ExpectedSHA256)
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, actualSHA) {
		return &VerifyResult{
			Verified:       false,
			PoELevel:       0,
			Status:         "hash_mismatch",
			ArtifactPath:   cleanRel,
			ArtifactSHA256: actualSHA,
			MatchedQuotes:  []string{},
			MissingQuotes:  nonNilSlice(req.Quotes),
			Reason:         fmt.Sprintf("SHA-256 mismatch: expected %s, got %s", expectedSHA, actualSHA),
		}, nil
	}

	// Verify server-signed provenance manifest.
	// Legacy artifacts without a manifest remain readable as unverified (PoE <= 1),
	// whereas tampered/invalid manifests fail closed at PoE 0.
	manifest, provErr := provenance.VerifyManifest(baseDir, cleanRel)
	if provErr != nil {
		if errors.Is(provErr, provenance.ErrManifestMissing) {
			return &VerifyResult{
				Verified:       false,
				PoELevel:       1,
				Status:         "unverified",
				ArtifactPath:   cleanRel,
				ArtifactSHA256: actualSHA,
				MatchedQuotes:  []string{},
				MissingQuotes:  nonNilSlice(req.Quotes),
				Reason:         "artifact lacks a server-signed provenance manifest (legacy/unverified capture; re-capture using a Cybermes tool)",
			}, nil
		}
		return &VerifyResult{
			Verified:       false,
			PoELevel:       0,
			Status:         "provenance_invalid",
			ArtifactPath:   cleanRel,
			ArtifactSHA256: actualSHA,
			MatchedQuotes:  []string{},
			MissingQuotes:  nonNilSlice(req.Quotes),
			Reason:         fmt.Sprintf("provenance manifest verification failed: %v", provErr),
		}, nil
	}

	content := string(data)
	// Slice strictly by signed manifest.ResponseOffset (and verify ResponseSHA256) when present
	// so attacker-controlled request bodies containing "--- RESPONSE ---" cannot forge proof (C-1).
	matchScope, respErr := extractSignedResponseSection(data, manifest)
	if respErr != nil {
		return &VerifyResult{
			Verified:       false,
			PoELevel:       0,
			Status:         "provenance_invalid",
			ArtifactPath:   cleanRel,
			ArtifactSHA256: actualSHA,
			MatchedQuotes:  []string{},
			MissingQuotes:  nonNilSlice(req.Quotes),
			Reason:         fmt.Sprintf("response section integrity check failed: %v", respErr),
		}, nil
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
		ArtifactPath:   cleanRel,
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

	// At least one specific quote matched + provenance & hash verified
	if len(missing) > 0 || !HasRawHTTPStructure(content) {
		res.Verified = true
		res.PoELevel = 2
		res.Status = "partially_verified"
		if len(missing) > 0 {
			res.Reason = fmt.Sprintf("matched %d/%d quotes on artifact", len(matched), len(matched)+len(missing))
		} else {
			res.Reason = "all quotes matched on provenanced artifact (non-HTTP or partial raw capture)"
		}
		return res, nil
	}

	// All specific quotes matched AND artifact has raw HTTP request/response structure
	res.Verified = true
	res.PoELevel = 3
	res.Status = "verified"
	res.Reason = "all specific quotes verified on provenanced raw HTTP request/response artifact"

	// Server-computed differential for PoE 4
	baseRel := strings.TrimSpace(req.BaselineArtifact)
	probeRel := strings.TrimSpace(req.ProbeArtifact)
	if baseRel != "" {
		if probeRel == "" {
			probeRel = cleanRel
		}
		cmpRes, cmpErr := CompareArtifacts(baseDir, baseRel, probeRel, CompareOptions{
			TargetSlug:        req.TargetSlug,
			TimingThresholdMs: req.TimingThresholdMs,
			IgnoreHeaders:     req.IgnoreHeaders,
		})
		if cmpErr != nil {
			res.Reason = fmt.Sprintf("verified at PoE 3 (differential check failed: %v)", cmpErr)
			return res, nil
		}
		res.Compare = cmpRes
		// Ensure the differential actually involves the verified artifact
		if (cmpRes.ProbePath == cleanRel || cmpRes.BaselinePath == cleanRel) && strings.HasPrefix(cmpRes.Verdict, "differential:") {
			res.PoELevel = 4
			res.Status = "verified_differential"
			res.Reason = fmt.Sprintf("all specific quotes verified on provenanced raw HTTP artifact with server-computed differential (%s)", cmpRes.Verdict)
		} else {
			res.Reason = fmt.Sprintf("verified at PoE 3 (differential check verdict: %s)", cmpRes.Verdict)
		}
	}

	return res, nil
}

type parsedHTTPResp struct {
	StatusCode int
	Headers    map[string]string
	Body       string
}

func extractSignedResponseSection(data []byte, m *provenance.Manifest) (string, error) {
	if m != nil && m.ResponseOffset > 0 {
		if m.ResponseOffset > int64(len(data)) {
			return "", fmt.Errorf("manifest response_offset %d exceeds artifact size %d", m.ResponseOffset, len(data))
		}
		respBytes := data[m.ResponseOffset:]
		if m.ResponseSHA256 != "" {
			actualRespSHA := provenance.HashBytes(respBytes)
			if !strings.EqualFold(actualRespSHA, m.ResponseSHA256) {
				return "", fmt.Errorf("response section sha256 mismatch: expected %s, got %s", m.ResponseSHA256, actualRespSHA)
			}
		}
		return string(respBytes), nil
	}
	content := string(data)
	// Fallback when ResponseOffset is unset: use LastIndex so injected delimiters in request body cannot shadow the real server response
	if idx := strings.LastIndex(content, "--- RESPONSE ---"); idx >= 0 {
		return content[idx+len("--- RESPONSE ---"):], nil
	}
	return content, nil
}

func extractReconSlug(cleanRel string) string {
	trimmed := strings.TrimPrefix(cleanRel, "recon/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[0]
}

func parseRawHTTPResponse(content string, m *provenance.Manifest, rawBytes []byte) parsedHTTPResp {
	var respSection string
	if m != nil && m.ResponseOffset > 0 && m.ResponseOffset <= int64(len(rawBytes)) {
		respSection = strings.ReplaceAll(string(rawBytes[m.ResponseOffset:]), "\r\n", "\n")
	} else {
		normalized := strings.ReplaceAll(content, "\r\n", "\n")
		respSection = normalized
		if idx := strings.LastIndex(normalized, "--- RESPONSE ---\n"); idx >= 0 {
			respSection = normalized[idx+len("--- RESPONSE ---\n"):]
		}
	}

	res := parsedHTTPResp{
		Headers: make(map[string]string),
	}

	headPart, bodyPart, hasBlank := strings.Cut(respSection, "\n\n")
	if !hasBlank {
		lines := strings.Split(respSection, "\n")
		if len(lines) > 0 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(lines[0])), "HTTP/") {
			res.StatusCode = parseHTTPStatusCode(lines[0])
			for _, line := range lines[1:] {
				if k, v, ok := strings.Cut(line, ":"); ok {
					res.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
				}
			}
			return res
		}
		res.Body = respSection
		return res
	}

	lines := strings.Split(headPart, "\n")
	if len(lines) > 0 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(lines[0])), "HTTP/") {
		res.StatusCode = parseHTTPStatusCode(lines[0])
		for _, line := range lines[1:] {
			if k, v, ok := strings.Cut(line, ":"); ok {
				res.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
		res.Body = bodyPart
		return res
	}

	res.Body = respSection
	return res
}

func parseHTTPStatusCode(statusLine string) int {
	fields := strings.Fields(statusLine)
	if len(fields) >= 2 {
		if code, err := strconv.Atoi(fields[1]); err == nil {
			return code
		}
	}
	return 0
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// CompareArtifacts performs server-side differential comparison between two provenanced
// artifacts under recon/. Both artifacts MUST pass provenance.VerifyManifest, and timing
// deltas are derived exclusively from the signed manifests (never caller-supplied floats).
func CompareArtifacts(baseDir, baselineRel, probeRel string, opts ...CompareOptions) (*CompareResult, error) {
	var opt CompareOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	threshold := opt.TimingThresholdMs
	if threshold <= 0 {
		threshold = 1500
	}

	cleanBase, baseBytes, err := readSafeReconArtifact(baseDir, baselineRel, opt.TargetSlug)
	if err != nil {
		return nil, fmt.Errorf("baseline artifact error: %w", err)
	}
	cleanProbe, probeBytes, err := readSafeReconArtifact(baseDir, probeRel, opt.TargetSlug)
	if err != nil {
		return nil, fmt.Errorf("probe artifact error: %w", err)
	}

	baseManifest, err := provenance.VerifyManifest(baseDir, cleanBase)
	if err != nil {
		return nil, fmt.Errorf("baseline provenance verification failed: %w", err)
	}
	probeManifest, err := provenance.VerifyManifest(baseDir, cleanProbe)
	if err != nil {
		return nil, fmt.Errorf("probe provenance verification failed: %w", err)
	}

	// Cross-target isolation (I-2): derive target slug from recon/<slug>/ paths AND manifest TargetSlug.
	basePathSlug := extractReconSlug(cleanBase)
	probePathSlug := extractReconSlug(cleanProbe)
	if basePathSlug != "" && probePathSlug != "" && basePathSlug != probePathSlug {
		return nil, fmt.Errorf("cross-target comparison rejected: baseline path slug %q != probe path slug %q", basePathSlug, probePathSlug)
	}
	if baseManifest.TargetSlug != "" && basePathSlug != "" && baseManifest.TargetSlug != basePathSlug {
		return nil, fmt.Errorf("baseline manifest target_slug %q does not match path slug %q", baseManifest.TargetSlug, basePathSlug)
	}
	if probeManifest.TargetSlug != "" && probePathSlug != "" && probeManifest.TargetSlug != probePathSlug {
		return nil, fmt.Errorf("probe manifest target_slug %q does not match path slug %q", probeManifest.TargetSlug, probePathSlug)
	}
	if baseManifest.TargetSlug != "" && probeManifest.TargetSlug != "" && baseManifest.TargetSlug != probeManifest.TargetSlug {
		return nil, fmt.Errorf("cross-target comparison rejected: baseline target_slug %q != probe target_slug %q", baseManifest.TargetSlug, probeManifest.TargetSlug)
	}

	// Verify response section integrity against signed manifest offset/hash (C-1)
	if _, err := extractSignedResponseSection(baseBytes, baseManifest); err != nil {
		return nil, fmt.Errorf("baseline response integrity failed: %w", err)
	}
	if _, err := extractSignedResponseSection(probeBytes, probeManifest); err != nil {
		return nil, fmt.Errorf("probe response integrity failed: %w", err)
	}

	ignored := map[string]struct{}{
		"date":         {},
		"etag":         {},
		"x-request-id": {},
		"set-cookie":   {},
		"cf-ray":       {},
		"age":          {},
	}
	for _, h := range opt.IgnoreHeaders {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			ignored[h] = struct{}{}
		}
	}

	baseParsed := parseRawHTTPResponse(string(baseBytes), baseManifest, baseBytes)
	probeParsed := parseRawHTTPResponse(string(probeBytes), probeManifest, probeBytes)

	bodyHashBase := sha256Hex(baseParsed.Body)
	bodyHashProbe := sha256Hex(probeParsed.Body)

	allHeaderKeys := make(map[string]struct{})
	for k := range baseParsed.Headers {
		if _, skip := ignored[k]; !skip {
			allHeaderKeys[k] = struct{}{}
		}
	}
	for k := range probeParsed.Headers {
		if _, skip := ignored[k]; !skip {
			allHeaderKeys[k] = struct{}{}
		}
	}
	var changedHeaders []string
	for k := range allHeaderKeys {
		if baseParsed.Headers[k] != probeParsed.Headers[k] {
			changedHeaders = append(changedHeaders, k)
		}
	}
	sort.Strings(changedHeaders)

	baseElapsed := baseManifest.ElapsedMs
	probeElapsed := probeManifest.ElapsedMs
	timingDelta := probeElapsed - baseElapsed
	absDelta := timingDelta
	if absDelta < 0 {
		absDelta = -absDelta
	}

	verdict := "idempotent"
	summary := "Responses are identical in status, body hash, and within timing threshold (volatile headers ignored)."
	switch {
	case baseParsed.StatusCode != probeParsed.StatusCode:
		verdict = "differential:status"
		summary = fmt.Sprintf("HTTP status changed from %d to %d.", baseParsed.StatusCode, probeParsed.StatusCode)
	case bodyHashBase != bodyHashProbe:
		verdict = "differential:content"
		summary = fmt.Sprintf("Response body differs (status %d unchanged; %d B vs %d B).", baseParsed.StatusCode, len(baseParsed.Body), len(probeParsed.Body))
	case (baseElapsed > 0 || probeElapsed > 0) && absDelta >= threshold:
		verdict = "differential:timing"
		summary = fmt.Sprintf("Significant timing differential detected: %d ms delta (threshold %d ms).", timingDelta, threshold)
	}

	verdictInput := fmt.Sprintf("%s|%s|%s|%d|%d|%s|%s|%d",
		verdict, cleanBase, cleanProbe, baseParsed.StatusCode, probeParsed.StatusCode, bodyHashBase, bodyHashProbe, timingDelta)

	return &CompareResult{
		Verdict:          verdict,
		BaselinePath:     cleanBase,
		ProbePath:        cleanProbe,
		StatusBaseline:   baseParsed.StatusCode,
		StatusProbe:      probeParsed.StatusCode,
		BodyHashBaseline: bodyHashBase,
		BodyHashProbe:    bodyHashProbe,
		TimingDeltaMs:    timingDelta,
		ChangedHeaders:   changedHeaders,
		VerdictSHA256:    sha256Hex(verdictInput),
		Summary:          summary,
	}, nil
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

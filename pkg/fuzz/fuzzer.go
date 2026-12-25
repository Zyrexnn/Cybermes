package fuzz

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FuzzMatch represents an endpoint discovered through fuzzing.
type FuzzMatch struct {
	URL            string `json:"url"`
	Path           string `json:"path"`
	StatusCode     int    `json:"status_code"`
	ContentLength  int64  `json:"content_length"`
	ResponseTimeMs int64  `json:"response_time_ms"`
	RedirectURL    string `json:"redirect_url,omitempty"`
}

// FuzzOptions configures fuzzing parameters.
type FuzzOptions struct {
	TargetURL      string
	WordlistPath   string
	Extensions     []string
	StatusCodes    []int
	Method         string
	Body           string
	RateLimit      int
	Timeout        time.Duration
	Headers        map[string]string
	Cookies        string
	ToolsDir       string
	RootDir        string
	PreferFfuf     bool
	MaxResults     int
	AutoCalibrate  bool
	Recursion      bool
	RecursionDepth int
	ParamWordlist  string
	URLValidator   func(ctx context.Context, rawURL string) error
	HTTPClient     *http.Client
	ProxyURL       string
}

// FuzzResult encapsulates discovery findings and execution metadata.
type FuzzResult struct {
	TargetURL    string      `json:"target_url"`
	TotalProbed  int         `json:"total_probed"`
	TotalMatched int         `json:"total_matched"`
	Shown        int         `json:"shown,omitempty"`
	SavedPath    string      `json:"saved_path,omitempty"`
	Matches      []FuzzMatch `json:"matches"`
	EngineUsed   string      `json:"engine_used"`
	DurationMs   int64       `json:"duration_ms"`
}

// Built-in core wordlist fallback if no wordlist file exists on disk
var defaultCommonPaths = []string{
	"api", "api/v1", "api/v2", "admin", "administrator", "login", "auth",
	"swagger", "swagger-ui.html", "openapi.json", "docs", "v1", "v2",
	"dashboard", "portal", "config", "env", ".env", ".git", ".git/config",
	"graphql", "health", "metrics", "debug", "actuator", "status",
	"users", "user", "accounts", "profile", "orders", "invoices", "documents",
	"upload", "uploads", "files", "static", "assets", "backup", "dump",
}

// FindFfufBinary checks if ffuf executable is in toolsDir or system PATH.
func FindFfufBinary(toolsDir string) string {
	if toolsDir != "" {
		for _, name := range []string{"ffuf.exe", "ffuf"} {
			binPath := filepath.Join(toolsDir, "bin", name)
			if path, err := exec.LookPath(binPath); err == nil {
				return path
			}
		}
	}
	if path, err := exec.LookPath("ffuf"); err == nil {
		return path
	}
	return ""
}

// ResolveWordlist locates a valid wordlist file or returns default paths.
// Confines customPath to toolsDir/wordlists (or explicit rootDirs if provided) and rejects
// path traversal ('..') or arbitrary outside system paths (C-4).
func ResolveWordlist(customPath, toolsDir string, rootDirs ...string) (string, []string, error) {
	if strings.TrimSpace(customPath) != "" {
		cleaned := strings.TrimSpace(customPath)
		if strings.Contains(cleaned, "..") {
			return "", nil, fmt.Errorf("unsafe wordlist path %q: traversal ('..') is forbidden", customPath)
		}
		// Bare filename: check toolsDir/wordlists first via os.OpenRoot
		if !strings.ContainsAny(cleaned, `/\`) && toolsDir != "" {
			wlDir := filepath.Join(toolsDir, "wordlists")
			if root, err := os.OpenRoot(wlDir); err == nil {
				defer root.Close()
				if fi, sErr := root.Stat(cleaned); sErr == nil && fi.Mode().IsRegular() {
					candidate := filepath.Join(wlDir, cleaned)
					lines, rErr := readLines(candidate)
					return candidate, lines, rErr
				}
			}
		}

		// Build allowed base directories for confinement
		var allowedBases []string
		if toolsDir != "" {
			allowedBases = append(allowedBases, filepath.Join(toolsDir, "wordlists"))
		}
		for _, rd := range rootDirs {
			if strings.TrimSpace(rd) != "" {
				allowedBases = append(allowedBases, rd)
			}
		}

		// Check against allowed bases via os.OpenRoot when bases are configured
		if len(allowedBases) > 0 {
			for _, base := range allowedBases {
				absBase, err := filepath.Abs(base)
				if err != nil {
					continue
				}
				var rel string
				if filepath.IsAbs(cleaned) {
					r, rErr := filepath.Rel(absBase, cleaned)
					if rErr != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
						continue
					}
					rel = r
				} else {
					rel = filepath.Clean(cleaned)
				}
				slashRel := filepath.ToSlash(rel)
				if slashRel == "" || slashRel == "." || strings.HasPrefix(slashRel, "../") || strings.HasPrefix(slashRel, "/") {
					continue
				}
				root, oErr := os.OpenRoot(absBase)
				if oErr != nil {
					continue
				}
				fi, sErr := root.Stat(slashRel)
				_ = root.Close()
				if sErr == nil && fi.Mode().IsRegular() {
					candidate := filepath.Join(absBase, filepath.FromSlash(slashRel))
					lines, rErr := readLines(candidate)
					return candidate, lines, rErr
				}
			}
			return "", nil, fmt.Errorf("custom wordlist %q is outside allowed wordlist/workspace directories", customPath)
		}

		// Fallback for standalone unit tests with no ToolsDir/RootDir: only allow relative or temp-dir files, block sensitive system roots
		if filepath.IsAbs(cleaned) {
			norm := filepath.ToSlash(filepath.Clean(cleaned))
			tmpPrefix := filepath.ToSlash(filepath.Clean(os.TempDir()))
			if !strings.HasPrefix(norm, tmpPrefix+"/") {
				return "", nil, fmt.Errorf("custom absolute wordlist %q rejected without explicit workspace/toolsDir", customPath)
			}
		}
		if fi, err := os.Stat(cleaned); err == nil && fi.Mode().IsRegular() {
			lines, rErr := readLines(cleaned)
			return cleaned, lines, rErr
		}
		return "", nil, fmt.Errorf("custom wordlist not accessible: %q", customPath)
	}

	if toolsDir != "" {
		candidates := []string{
			filepath.Join(toolsDir, "wordlists", "common.txt"),
			filepath.Join(toolsDir, "wordlists", "api-endpoints.txt"),
			filepath.Join(toolsDir, "wordlists", "raft-medium-directories.txt"),
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				lines, err := readLines(c)
				return c, lines, err
			}
		}
	}

	return "", defaultCommonPaths, nil
}

func readLines(filePath string) ([]string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

// FuzzEndpoints executes rate-controlled directory and endpoint fuzzing.
func FuzzEndpoints(ctx context.Context, opts FuzzOptions) (*FuzzResult, error) {
	if opts.TargetURL == "" {
		return nil, fmt.Errorf("target URL cannot be empty")
	}

	if !strings.Contains(opts.TargetURL, "://") {
		opts.TargetURL = "https://" + opts.TargetURL
	}

	baseURL, err := url.Parse(opts.TargetURL)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}

	if opts.RateLimit <= 0 {
		opts.RateLimit = 10
	} else if opts.RateLimit > 50 {
		opts.RateLimit = 50
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	// MaxResults <= 0 means unlimited (return all matches without slicing).

	if len(opts.StatusCodes) == 0 {
		opts.StatusCodes = []int{200, 204, 301, 302, 307, 401, 403, 405}
	}
	if strings.TrimSpace(opts.Method) == "" {
		opts.Method = "GET"
	} else {
		opts.Method = strings.ToUpper(strings.TrimSpace(opts.Method))
	}
	if opts.Recursion && opts.RecursionDepth <= 0 {
		opts.RecursionDepth = 1
	}

	wordlistFile, wordlistLines, wlErr := ResolveWordlist(opts.WordlistPath, opts.ToolsDir, opts.RootDir)
	if wlErr != nil {
		return nil, wlErr
	}

	startTime := time.Now()
	var matches []FuzzMatch
	var totalProbed int
	var engineUsed string

	if opts.PreferFfuf && wordlistFile != "" {
		ffufBin := FindFfufBinary(opts.ToolsDir)
		if ffufBin != "" {
			effectiveWL := wordlistFile
			var cleanupTmp string
			canRunFfuf := true
			if opts.URLValidator != nil {
				// Pre-filter wordlist (including extensions) so ffuf never probes out-of-scope paths (C-3).
				var allowedWords []string
				baseStr := strings.TrimRight(baseURL.String(), "/")
				for _, w := range wordlistLines {
					cleanW := strings.TrimLeft(w, "/")
					if cleanW == "" {
						continue
					}
					if opts.URLValidator(ctx, baseStr+"/"+cleanW) == nil {
						allowedWords = append(allowedWords, cleanW)
					}
					for _, ext := range opts.Extensions {
						if !strings.HasPrefix(ext, ".") {
							ext = "." + ext
						}
						if opts.URLValidator(ctx, baseStr+"/"+cleanW+ext) == nil {
							allowedWords = append(allowedWords, cleanW+ext)
						}
					}
				}
				tmpF, tmpErr := os.CreateTemp("", "cybermes-ffuf-wl-*.txt")
				if tmpErr != nil {
					// Fail closed: never fall back to unfiltered wordlistFile when URLValidator is active!
					canRunFfuf = false
				} else {
					_, _ = tmpF.WriteString(strings.Join(allowedWords, "\n") + "\n")
					_ = tmpF.Close()
					effectiveWL = tmpF.Name()
					cleanupTmp = tmpF.Name()
				}
			}
			if canRunFfuf {
				var err error
				matches, totalProbed, err = runFfuf(ctx, ffufBin, baseURL.String(), effectiveWL, opts)
				if cleanupTmp != "" {
					_ = os.Remove(cleanupTmp)
				}
				// Do NOT double-scan with native fuzzer if ffuf succeeded cleanly with 0 matches (I-9).
				if err == nil {
					engineUsed = "ffuf"
				}
			}
		}
	}

	if engineUsed == "" {
		var err error
		matches, totalProbed, err = runNativeFuzzer(ctx, baseURL, wordlistLines, opts)
		if err != nil {
			return nil, fmt.Errorf("native fuzzing failed: %w", err)
		}
		engineUsed = "native_go"
	}

	// Sort matches: 200/204 first, then 301/302, then 401/403
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].StatusCode == matches[j].StatusCode {
			return matches[i].Path < matches[j].Path
		}
		return matches[i].StatusCode < matches[j].StatusCode
	})

	totalMatched := len(matches)
	if opts.MaxResults > 0 && len(matches) > opts.MaxResults {
		matches = matches[:opts.MaxResults]
	}

	duration := time.Since(startTime)

	return &FuzzResult{
		TargetURL:    opts.TargetURL,
		TotalProbed:  totalProbed,
		TotalMatched: totalMatched,
		Shown:        len(matches),
		Matches:      matches,
		EngineUsed:   engineUsed,
		DurationMs:   duration.Milliseconds(),
	}, nil
}

type ffufJSON struct {
	Results []struct {
		Input    map[string]string `json:"input"`
		URL      string            `json:"url"`
		Status   int               `json:"status"`
		Length   int64             `json:"length"`
		Duration int64             `json:"duration"`
		Redirect string            `json:"redirectlocation"`
	} `json:"results"`
}

func runFfuf(ctx context.Context, ffufPath, targetURL, wordlistFile string, opts FuzzOptions) ([]FuzzMatch, int, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	statusStrings := make([]string, len(opts.StatusCodes))
	for i, sc := range opts.StatusCodes {
		statusStrings[i] = strconv.Itoa(sc)
	}

	fuzzURL := strings.TrimRight(targetURL, "/") + "/FUZZ"
	args := []string{
		"-u", fuzzURL,
		"-w", wordlistFile,
		"-mc", strings.Join(statusStrings, ","),
		"-rate", fmt.Sprintf("%d", opts.RateLimit),
		"-timeout", "5",
		"-s",
		"-json",
	}
	if opts.Method != "" && opts.Method != "GET" {
		args = append(args, "-X", opts.Method)
	}
	if opts.Body != "" {
		args = append(args, "-d", opts.Body)
	}
	if opts.AutoCalibrate {
		args = append(args, "-ac")
	}
	if opts.Recursion {
		args = append(args, "-recursion", "-recursion-depth", strconv.Itoa(opts.RecursionDepth))
	}
	if opts.ProxyURL != "" {
		args = append(args, "-x", opts.ProxyURL)
	}
	if len(opts.Extensions) > 0 && opts.URLValidator == nil {
		var exts []string
		for _, ext := range opts.Extensions {
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			exts = append(exts, ext)
		}
		args = append(args, "-e", strings.Join(exts, ","))
	}

	if opts.Cookies != "" {
		hasCookieHeader := false
		for k := range opts.Headers {
			if strings.EqualFold(k, "cookie") {
				hasCookieHeader = true
				break
			}
		}
		if !hasCookieHeader {
			args = append(args, "-H", fmt.Sprintf("Cookie: %s", opts.Cookies))
		}
	}

	for k, v := range opts.Headers {
		if strings.TrimSpace(k) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", strings.TrimSpace(k), strings.TrimSpace(v)))
		}
	}

	cmd := exec.CommandContext(cmdCtx, ffufPath, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	if err := cmd.Run(); err != nil && stdout.Len() == 0 {
		return nil, 0, err
	}

	var parsed ffufJSON
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		// Try parsing newline delimited JSON
		scanner := bufio.NewScanner(&stdout)
		var matches []FuzzMatch
		for scanner.Scan() {
			line := scanner.Bytes()
			var single struct {
				URL      string `json:"url"`
				Input    map[string]string `json:"input"`
				Status   int    `json:"status"`
				Length   int64  `json:"length"`
				Redirect string `json:"redirectlocation"`
			}
			if err := json.Unmarshal(line, &single); err == nil && single.Status > 0 {
				path := single.Input["FUZZ"]
				if path == "" {
					path = single.URL
				}
				matches = append(matches, FuzzMatch{
					URL:           single.URL,
					Path:          path,
					StatusCode:    single.Status,
					ContentLength: single.Length,
					RedirectURL:   single.Redirect,
				})
			}
		}
		return matches, len(matches), nil
	}

	var matches []FuzzMatch
	for _, r := range parsed.Results {
		path := r.Input["FUZZ"]
		if path == "" {
			path = r.URL
		}
		matches = append(matches, FuzzMatch{
			URL:            r.URL,
			Path:           path,
			StatusCode:     r.Status,
			ContentLength:  r.Length,
			ResponseTimeMs: r.Duration / 1000000,
			RedirectURL:    r.Redirect,
		})
	}

	return matches, len(matches), nil
}

func runNativeFuzzer(ctx context.Context, baseURL *url.URL, words []string, opts FuzzOptions) ([]FuzzMatch, int, error) {
	statusSet := make(map[int]bool)
	for _, sc := range opts.StatusCodes {
		statusSet[sc] = true
	}

	// Prepare paths with extensions
	var candidatePaths []string
	for _, w := range words {
		w = strings.TrimLeft(w, "/")
		if w == "" {
			continue
		}
		candidatePaths = append(candidatePaths, w)
		for _, ext := range opts.Extensions {
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			candidatePaths = append(candidatePaths, w+ext)
		}
	}

	var client *http.Client
	if opts.HTTPClient != nil {
		client = opts.HTTPClient
	} else {
		client = &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
				DisableKeepAlives: true,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	method := opts.Method
	if method == "" {
		method = "GET"
	}

	doProbe := func(targetEndpoint string) (statusCode int, contentLen int64, bodyHash string, redirectLoc string, durMs int64, ok bool) {
		if opts.URLValidator != nil {
			if err := opts.URLValidator(ctx, targetEndpoint); err != nil {
				return 0, 0, "", "", 0, false
			}
		}
		var bodyReader io.Reader
		if opts.Body != "" {
			bodyReader = strings.NewReader(opts.Body)
		}
		req, err := http.NewRequestWithContext(ctx, method, targetEndpoint, bodyReader)
		if err != nil {
			return 0, 0, "", "", 0, false
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/3.5 (API Fuzzer)")
		req.Header.Set("Accept", "*/*")
		if opts.Cookies != "" {
			req.Header.Set("Cookie", opts.Cookies)
		}
		for k, v := range opts.Headers {
			if strings.TrimSpace(k) != "" {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}

		start := time.Now()
		resp, err := client.Do(req)
		dur := time.Since(start)
		if err != nil {
			return 0, 0, "", "", 0, false
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()

		cLen := resp.ContentLength
		if cLen < 0 {
			cLen = int64(len(bodyBytes))
		}
		sum := sha256.Sum256(bodyBytes)
		return resp.StatusCode, cLen, hex.EncodeToString(sum[:]), resp.Header.Get("Location"), dur.Milliseconds(), true
	}

	// Auto-calibration baseline for soft-404 suppression (R-09)
	type soft404Sig struct {
		active   bool
		static   bool
		status   int
		length   int64
		bodyHash string
	}
	var baseline soft404Sig
	baseStr := strings.TrimRight(baseURL.String(), "/")
	if opts.AutoCalibrate {
		s1, l1, h1, _, _, ok1 := doProbe(baseStr + "/cybermes_cal_nonexistent_98a71b")
		s2, l2, h2, _, _, ok2 := doProbe(baseStr + "/cybermes_cal_nonexistent_44c20f")
		if ok1 && ok2 && s1 == s2 {
			diff := l1 - l2
			if diff < 0 {
				diff = -diff
			}
			if h1 == h2 {
				baseline = soft404Sig{active: true, static: true, status: s1, length: l1, bodyHash: h1}
			} else if diff <= 32 {
				baseline = soft404Sig{active: true, static: false, status: s1, length: l1, bodyHash: h1}
			}
		}
	}

	isSoft404 := func(status int, length int64, bodyHash string) bool {
		if !baseline.active || status != baseline.status {
			return false
		}
		if bodyHash == baseline.bodyHash {
			return true
		}
		if baseline.static {
			return false
		}
		diff := length - baseline.length
		if diff < 0 {
			diff = -diff
		}
		return diff <= 8
	}

	rateDelay := time.Duration(1000/opts.RateLimit) * time.Millisecond
	if rateDelay <= 0 {
		rateDelay = time.Millisecond
	}
	throttle := time.NewTicker(rateDelay)
	defer throttle.Stop()

	var matches []FuzzMatch
	var matchesMu sync.Mutex
	totalProbed := 0

	runBatch := func(prefix string, paths []string) []FuzzMatch {
		var batchMatches []FuzzMatch
		var batchMu sync.Mutex

		jobs := make(chan string, len(paths))
		for _, p := range paths {
			if prefix != "" {
				jobs <- strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(p, "/")
			} else {
				jobs <- p
			}
		}
		close(jobs)

		numWorkers := 5
		var wg sync.WaitGroup
		for i := 0; i < numWorkers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for path := range jobs {
					select {
					case <-ctx.Done():
						return
					case <-throttle.C:
					}

					targetEndpoint := baseStr + "/" + path
					if opts.URLValidator != nil {
						if err := opts.URLValidator(ctx, targetEndpoint); err != nil {
							continue
						}
					}

					statusCode, contentLen, bodyHash, redirectLoc, durMs, ok := doProbe(targetEndpoint)
					matchesMu.Lock()
					totalProbed++
					matchesMu.Unlock()
					if !ok {
						continue
					}
					if isSoft404(statusCode, contentLen, bodyHash) {
						continue
					}
					if statusSet[statusCode] {
						m := FuzzMatch{
							URL:            targetEndpoint,
							Path:           path,
							StatusCode:     statusCode,
							ContentLength:  contentLen,
							ResponseTimeMs: durMs,
							RedirectURL:    redirectLoc,
						}
						batchMu.Lock()
						batchMatches = append(batchMatches, m)
						batchMu.Unlock()
					}
				}
			}()
		}
		wg.Wait()
		return batchMatches
	}

	initialMatches := runBatch("", candidatePaths)
	matches = append(matches, initialMatches...)

	// Optional bounded recursion into discovered directory-like paths
	if opts.Recursion && opts.RecursionDepth > 0 {
		currentLevel := initialMatches
		for depth := 0; depth < opts.RecursionDepth && len(currentLevel) > 0; depth++ {
			var nextLevel []FuzzMatch
			for _, m := range currentLevel {
				if ctx.Err() != nil {
					break
				}
				cleanP := strings.Trim(m.Path, "/")
				if cleanP == "" || strings.Contains(filepath.Base(cleanP), ".") {
					continue
				}
				if m.StatusCode == 200 || m.StatusCode == 301 || m.StatusCode == 302 || m.StatusCode == 403 {
					subMatches := runBatch(cleanP, words)
					matches = append(matches, subMatches...)
					nextLevel = append(nextLevel, subMatches...)
				}
			}
			currentLevel = nextLevel
		}
	}

	// Optional query parameter discovery (ParamWordlist)
	if strings.TrimSpace(opts.ParamWordlist) != "" {
		_, paramWords, pErr := ResolveWordlist(opts.ParamWordlist, opts.ToolsDir, opts.RootDir)
		if pErr == nil && len(paramWords) > 0 {
			baseStatus, baseLen, baseHash, _, _, baseOK := doProbe(baseURL.String())
			_, _, baseHash2, _, _, baseOK2 := doProbe(baseURL.String())
			baseStatic := baseOK2 && baseHash == baseHash2
			if baseOK {
				sep := "?"
				if strings.Contains(baseURL.String(), "?") {
					sep = "&"
				}
				for _, param := range paramWords {
					if ctx.Err() != nil {
						break
					}
					param = strings.TrimSpace(param)
					if param == "" {
						continue
					}
					select {
					case <-ctx.Done():
						break
					case <-throttle.C:
					}
					paramPath := sep + url.QueryEscape(param) + "=cybermes_probe_1"
					probeURL := baseURL.String() + paramPath
					st, cLen, bHash, redir, durMs, ok := doProbe(probeURL)
					totalProbed++
					if !ok {
						continue
					}
					lenDiff := cLen - baseLen
					if lenDiff < 0 {
						lenDiff = -lenDiff
					}
					changed := st != baseStatus || (baseStatic && bHash != baseHash) || (!baseStatic && bHash != baseHash && lenDiff > 16)
					if changed {
						matches = append(matches, FuzzMatch{
							URL:            probeURL,
							Path:           paramPath,
							StatusCode:     st,
							ContentLength:  cLen,
							ResponseTimeMs: durMs,
							RedirectURL:    redir,
						})
					}
				}
			}
		}
	}

	return matches, totalProbed, nil
}

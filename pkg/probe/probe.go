package probe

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
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

var probeRawSeq atomic.Uint64

var titleRegex = regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)

// TLSInfo contains extracted SSL/TLS certificate details.
type TLSInfo struct {
	Version     string   `json:"version,omitempty"`
	CipherSuite string   `json:"cipher_suite,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	DNSNames    []string `json:"dns_names,omitempty"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
}

// ProbeResult encapsulates all HTTP inspection and tech detection findings.
type ProbeResult struct {
	URL            string            `json:"url"`
	Scheme         string            `json:"scheme"`
	Host           string            `json:"host"`
	Port           string            `json:"port,omitempty"`
	StatusCode     int               `json:"status_code"`
	StatusText     string            `json:"status_text"`
	Title          string            `json:"title,omitempty"`
	WebServer      string            `json:"web_server,omitempty"`
	ContentType    string            `json:"content_type,omitempty"`
	ContentLength  int64             `json:"content_length,omitempty"`
	ResponseTimeMs int64             `json:"response_time_ms"`
	RedirectURL    string            `json:"redirect_url,omitempty"`
	Technologies   []string          `json:"technologies"`
	TLSInfo        *TLSInfo          `json:"tls_info,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	SetCookies     []string          `json:"set_cookies,omitempty"`
	RawPath        string            `json:"raw_path,omitempty"`
	ResponseOffset int64             `json:"-"`
	ResponseSHA256 string            `json:"-"`
	EngineUsed     string            `json:"engine_used"`
}

// ProbeOptions defines configuration parameters for probing.
type ProbeOptions struct {
	TargetURL         string
	Timeout           time.Duration
	FollowRedirects   bool
	ToolsDir          string
	UserAgent         string
	PreferHttpx       bool
	Headers           map[string]string
	Cookies           string
	SaveRaw           bool
	RawDir            string
	RedirectValidator func(nextURL string) error
	HTTPClient        *http.Client
	ProxyURL          string
}

// ExtractTitle finds the <title> tag text inside an HTML body.
func ExtractTitle(htmlBody string) string {
	matches := titleRegex.FindStringSubmatch(htmlBody)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}

// ProbeTarget executes an active HTTP probe, attempting httpx first if requested/available, or native Go.
func ProbeTarget(ctx context.Context, opts ProbeOptions) (*ProbeResult, error) {
	if opts.TargetURL == "" {
		return nil, fmt.Errorf("target URL cannot be empty")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/2.1 (Security Assessment)"
	}

	if opts.PreferHttpx {
		res, err := ProbeHttpx(ctx, opts)
		if err == nil && res != nil {
			// Post-validate final URL if RedirectValidator is configured
			if opts.RedirectValidator == nil || res.URL == "" || opts.RedirectValidator(res.URL) == nil {
				return res, nil
			}
		}
		// Fallback cleanly to native Go
	}

	return ProbeNative(ctx, opts)
}

// ProbeNative performs pure Go net/http probing with TLS analysis and technology detection.
func ProbeNative(ctx context.Context, opts ProbeOptions) (*ProbeResult, error) {
	rawTarget := strings.TrimSpace(opts.TargetURL)
	if !strings.Contains(rawTarget, "://") {
		rawTarget = "http://" + rawTarget
	}

	parsedURL, err := url.Parse(rawTarget)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	var tlsState *tls.ConnectionState
	var redirectURL string
	var client *http.Client
	if opts.HTTPClient != nil {
		// Clone client shell so we preserve guarded Transport & CheckRedirect while capturing redirectURL
		baseCheckRedirect := opts.HTTPClient.CheckRedirect
		c := *opts.HTTPClient
		c.Timeout = opts.Timeout
		c.CheckRedirect = func(nextReq *http.Request, via []*http.Request) error {
			redirectURL = nextReq.URL.String()
			if baseCheckRedirect != nil {
				if err := baseCheckRedirect(nextReq, via); err != nil {
					return err
				}
			} else if !opts.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if opts.RedirectValidator != nil {
				if err := opts.RedirectValidator(nextReq.URL.String()); err != nil {
					return err
				}
			}
			return nil
		}
		client = &c
	} else {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // Assessment mode allows self-signed/internal certs
			},
			DisableKeepAlives: true,
		}
		client = &http.Client{
			Transport: transport,
			Timeout:   opts.Timeout,
			CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
				redirectURL = nextReq.URL.String()
				if !opts.FollowRedirects {
					return http.ErrUseLastResponse
				}
				if len(via) >= 10 {
					return fmt.Errorf("stopped after 10 redirects")
				}
				if opts.RedirectValidator != nil {
					if err := opts.RedirectValidator(nextReq.URL.String()); err != nil {
						return err
					}
				}
				if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && strings.EqualFold(nextReq.URL.Scheme, "http") {
					nextReq.Header.Del("Authorization")
					nextReq.Header.Del("Cookie")
				}
				return nil
			},
		}
	}

	req, err := http.NewRequestWithContext(ctx, "GET", rawTarget, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP request: %w", err)
	}
	req.Header.Set("User-Agent", opts.UserAgent)
	req.Header.Set("Accept", "*/*")

	if opts.Cookies != "" {
		req.Header.Set("Cookie", opts.Cookies)
	}
	for k, v := range opts.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}

	startTime := time.Now()
	resp, err := client.Do(req)
	duration := time.Since(startTime)

	if err != nil {
		return nil, fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.TLS != nil {
		tlsState = resp.TLS
	}

	// Read first 1MB of body for fingerprinting & title
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	bodyStr := string(bodyBytes)

	// Extract Headers
	headerMap := make(map[string]string)
	for k, v := range resp.Header {
		headerMap[k] = strings.Join(v, ", ")
	}
	setCookies := append([]string(nil), resp.Header.Values("Set-Cookie")...)

	title := ExtractTitle(bodyStr)
	serverHeader := resp.Header.Get("Server")
	contentType := resp.Header.Get("Content-Type")

	// Detect Technologies
	techs := DetectTechnologies(resp.Header, resp.Cookies(), bodyStr)

	// TLS details
	var tlsInfo *TLSInfo
	if tlsState != nil {
		tlsInfo = &TLSInfo{
			Version:     tlsVersionToString(tlsState.Version),
			CipherSuite: tls.CipherSuiteName(tlsState.CipherSuite),
		}
		if len(tlsState.PeerCertificates) > 0 {
			cert := tlsState.PeerCertificates[0]
			tlsInfo.Issuer = cert.Issuer.CommonName
			tlsInfo.Subject = cert.Subject.CommonName
			tlsInfo.DNSNames = cert.DNSNames
			tlsInfo.ExpiresAt = cert.NotAfter.Format(time.RFC3339)
		}
	}

	var rawPath string
	var respOffset int64
	var respSHA string
	if opts.SaveRaw && opts.RawDir != "" {
		if err := os.MkdirAll(opts.RawDir, 0755); err == nil {
			fileName := fmt.Sprintf("probe_%d_%d.txt", time.Now().UnixNano(), probeRawSeq.Add(1))
			fullPath := filepath.Join(opts.RawDir, fileName)
			var rawBuf strings.Builder
			reqURI := parsedURL.RequestURI()
			if reqURI == "" {
				reqURI = "/"
			}
			rawBuf.WriteString(fmt.Sprintf("%s %s HTTP/1.1\nHost: %s\n", req.Method, reqURI, parsedURL.Host))
			reqHeaderKeys := make([]string, 0, len(req.Header))
			for k := range req.Header {
				reqHeaderKeys = append(reqHeaderKeys, k)
			}
			sort.Strings(reqHeaderKeys)
			for _, k := range reqHeaderKeys {
				valStr := strings.Join(req.Header[k], ", ")
				if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
					valStr = "[REDACTED]"
				}
				rawBuf.WriteString(fmt.Sprintf("%s: %s\n", k, valStr))
			}
			rawBuf.WriteString("\n--- RESPONSE ---\n")
			respOffset = int64(rawBuf.Len())
			var respBuf strings.Builder
			respBuf.WriteString(fmt.Sprintf("%s %d %s\n", resp.Proto, resp.StatusCode, http.StatusText(resp.StatusCode)))
			respHeaderKeys := make([]string, 0, len(resp.Header))
			for k := range resp.Header {
				respHeaderKeys = append(respHeaderKeys, k)
			}
			sort.Strings(respHeaderKeys)
			for _, k := range respHeaderKeys {
				respBuf.WriteString(fmt.Sprintf("%s: %s\n", k, strings.Join(resp.Header[k], ", ")))
			}
			respBuf.WriteString("\n")
			respBuf.Write(bodyBytes)
			respStr := respBuf.String()
			sum := sha256.Sum256([]byte(respStr))
			respSHA = hex.EncodeToString(sum[:])
			rawBuf.WriteString(respStr)
			if err := os.WriteFile(fullPath, []byte(rawBuf.String()), 0600); err == nil {
				rawPath = fullPath
			}
		}
	}

	return &ProbeResult{
		URL:            rawTarget,
		Scheme:         parsedURL.Scheme,
		Host:           parsedURL.Hostname(),
		Port:           parsedURL.Port(),
		StatusCode:     resp.StatusCode,
		StatusText:     http.StatusText(resp.StatusCode),
		Title:          title,
		WebServer:      serverHeader,
		ContentType:    contentType,
		ContentLength:  resp.ContentLength,
		ResponseTimeMs: duration.Milliseconds(),
		RedirectURL:    redirectURL,
		Technologies:   techs,
		TLSInfo:        tlsInfo,
		Headers:        headerMap,
		SetCookies:     setCookies,
		RawPath:        rawPath,
		ResponseOffset: respOffset,
		ResponseSHA256: respSHA,
		EngineUsed:     "native_go",
	}, nil
}

// FindHttpxBinary checks for httpx executable in toolsDir or system PATH.
func FindHttpxBinary(toolsDir string) string {
	if toolsDir != "" {
		for _, name := range []string{"httpx.exe", "httpx"} {
			binPath := filepath.Join(toolsDir, "bin", name)
			if path, err := exec.LookPath(binPath); err == nil {
				return path
			}
		}
	}
	if path, err := exec.LookPath("httpx"); err == nil {
		return path
	}
	return ""
}

// ProbeHttpx executes external httpx binary if present and parses JSON output.
func ProbeHttpx(ctx context.Context, opts ProbeOptions) (*ProbeResult, error) {
	httpxPath := FindHttpxBinary(opts.ToolsDir)
	if httpxPath == "" {
		return nil, fmt.Errorf("httpx binary not found")
	}

	timeoutSec := int(opts.Timeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = 10
	}

	args := []string{
		"-u", opts.TargetURL,
		"-silent",
		"-status-code",
		"-title",
		"-tech-detect",
		"-json",
		"-irr",
		"-timeout", fmt.Sprintf("%d", timeoutSec),
	}
	if opts.ProxyURL != "" {
		args = append(args, "-http-proxy", opts.ProxyURL)
	}
	if opts.FollowRedirects {
		args = append(args, "-fr")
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

	cmd := exec.CommandContext(ctx, httpxPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	startTime := time.Now()
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("httpx execution failed: %w (stderr: %s)", err, stderr.String())
	}
	duration := time.Since(startTime)

	var httpxOut struct {
		URL         string   `json:"url"`
		StatusCode  int      `json:"status_code"`
		Title       string   `json:"title"`
		WebServer   string   `json:"webserver"`
		Tech        []string `json:"tech"`
		Host        string   `json:"host"`
		Port        string   `json:"port"`
		Scheme      string   `json:"scheme"`
		ContentType string   `json:"content_type"`
		Request     string   `json:"request"`
		RawHeader   string   `json:"raw_header"`
		Body        string   `json:"body"`
		TLS         *struct {
			Version string `json:"version"`
			Subject string `json:"subject_dn"`
			Issuer  string `json:"issuer_dn"`
		} `json:"tls"`
	}

	parsed := false
	scanner := bufio.NewScanner(&stdout)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) > 0 && line[0] == '{' {
			if err := json.Unmarshal(line, &httpxOut); err == nil && httpxOut.URL != "" {
				parsed = true
				break
			}
		}
	}

	if !parsed {
		return nil, fmt.Errorf("failed to parse valid JSON from httpx output: %s", stdout.String())
	}

	var tlsInfo *TLSInfo
	if httpxOut.TLS != nil {
		tlsInfo = &TLSInfo{
			Version: httpxOut.TLS.Version,
			Subject: httpxOut.TLS.Subject,
			Issuer:  httpxOut.TLS.Issuer,
		}
	}

	var rawPath string
	var respOffset int64
	var respSHA string
	if opts.SaveRaw && opts.RawDir != "" {
		if err := os.MkdirAll(opts.RawDir, 0755); err == nil {
			fileName := fmt.Sprintf("probe_%d_%d.txt", time.Now().UnixNano(), probeRawSeq.Add(1))
			fullPath := filepath.Join(opts.RawDir, fileName)
			var rawBuf strings.Builder
			reqSection := redactRawHeaders(httpxOut.Request)
			if strings.TrimSpace(reqSection) == "" {
				reqSection = fmt.Sprintf("GET %s HTTP/1.1\nHost: %s\n", opts.TargetURL, httpxOut.Host)
			}
			rawBuf.WriteString(strings.TrimRight(reqSection, "\r\n"))
			rawBuf.WriteString("\n\n--- RESPONSE ---\n")
			respOffset = int64(rawBuf.Len())
			var respBuf strings.Builder
			if strings.TrimSpace(httpxOut.RawHeader) != "" {
				respBuf.WriteString(strings.TrimRight(httpxOut.RawHeader, "\r\n"))
				respBuf.WriteString("\n\n")
			} else {
				respBuf.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\nContent-Type: %s\n\n", httpxOut.StatusCode, http.StatusText(httpxOut.StatusCode), httpxOut.ContentType))
			}
			respBuf.WriteString(httpxOut.Body)
			respStr := respBuf.String()
			sum := sha256.Sum256([]byte(respStr))
			respSHA = hex.EncodeToString(sum[:])
			rawBuf.WriteString(respStr)
			if err := os.WriteFile(fullPath, []byte(rawBuf.String()), 0600); err == nil {
				_ = os.Chmod(fullPath, 0600)
				rawPath = fullPath
			}
		}
	}

	headers, setCookies := parseRawHTTPHeaders(httpxOut.RawHeader)

	return &ProbeResult{
		URL:            httpxOut.URL,
		Scheme:         httpxOut.Scheme,
		Host:           httpxOut.Host,
		Port:           httpxOut.Port,
		StatusCode:     httpxOut.StatusCode,
		StatusText:     http.StatusText(httpxOut.StatusCode),
		Title:          httpxOut.Title,
		WebServer:      httpxOut.WebServer,
		ContentType:    httpxOut.ContentType,
		ResponseTimeMs: duration.Milliseconds(),
		Technologies:   httpxOut.Tech,
		TLSInfo:        tlsInfo,
		Headers:        headers,
		SetCookies:     setCookies,
		RawPath:        rawPath,
		ResponseOffset: respOffset,
		ResponseSHA256: respSHA,
		EngineUsed:     "httpx",
	}, nil
}

// parseRawHTTPHeaders parses an HTTP response header block into a header map
// (preserving original casing) and separate Set-Cookie values (avoiding comma
// splitting ambiguity).
func parseRawHTTPHeaders(raw string) (map[string]string, []string) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	var headers map[string]string
	var setCookies []string
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i == 0 && strings.HasPrefix(strings.ToUpper(line), "HTTP/") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key == "" {
			continue
		}
		if headers == nil {
			headers = make(map[string]string)
		}
		if strings.EqualFold(key, "Set-Cookie") {
			setCookies = append(setCookies, val)
		}
		if existing, exists := headers[key]; exists {
			headers[key] = existing + ", " + val
		} else {
			headers[key] = val
		}
	}
	return headers, setCookies
}

func redactRawHeaders(rawReq string) string {
	if rawReq == "" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(rawReq, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if k, _, ok := strings.Cut(line, ":"); ok {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "authorization" || lk == "cookie" {
				lines[i] = strings.TrimSpace(k) + ": [REDACTED]"
			}
		}
	}
	return strings.Join(lines, "\n")
}

func tlsVersionToString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("TLS 0x%04x", v)
	}
}

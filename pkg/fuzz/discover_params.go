package fuzz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ProbeResult holds the stable fingerprint of one HTTP response used for param comparison.
type ProbeResult struct {
	StatusCode int
	ContentLen int64
	BodyHash   string
	Redirect   string
	ElapsedMs  int64
	OK         bool
	// Err is set when the scope validator rejected the request before it was sent.
	Err error
}

// ProbeFunc performs one request and returns its fingerprint. It MUST be called
// for every outbound request so scope validation stays in a single place.
type ProbeFunc func(ctx context.Context, targetURL string) ProbeResult

// DiscoverParamsOptions configures hidden query-parameter discovery.
type DiscoverParamsOptions struct {
	BaseURL      *url.URL
	ParamWords   []string
	RateLimit    int
	Timeout      time.Duration
	ProbeValue   string
	HTTPClient   *http.Client
	URLValidator func(ctx context.Context, rawURL string) error
	// Probe overrides request execution (method, headers, cookies). When nil a GET probe
	// built from HTTPClient and URLValidator is used.
	Probe ProbeFunc
}

// ParamFinding is a query parameter whose presence changes the baseline response.
type ParamFinding struct {
	Param          string `json:"param"`
	URL            string `json:"url"`
	StatusCode     int    `json:"status_code"`
	ContentLength  int64  `json:"content_length"`
	ResponseTimeMs int64  `json:"response_time_ms"`
	RedirectURL    string `json:"redirect_url,omitempty"`
}

// DiscoverParamsResult summarizes a parameter discovery run.
type DiscoverParamsResult struct {
	TargetURL   string         `json:"target_url"`
	TotalProbed int            `json:"total_probed"`
	Found       []ParamFinding `json:"found"`
	DurationMs  int64          `json:"duration_ms"`
}

// NewProbeFunc builds a ProbeFunc that reuses fuzz options (method, headers, cookies)
// and routes every request through opts.HTTPClient and opts.URLValidator.
func NewProbeFunc(ctx context.Context, opts FuzzOptions) ProbeFunc {
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}
	return func(pctx context.Context, targetURL string) ProbeResult {
		if opts.URLValidator != nil {
			if err := opts.URLValidator(pctx, targetURL); err != nil {
				return ProbeResult{Err: err}
			}
		}
		var bodyReader io.Reader
		if opts.Body != "" {
			bodyReader = strings.NewReader(opts.Body)
		}
		req, err := http.NewRequestWithContext(pctx, method, targetURL, bodyReader)
		if err != nil {
			return ProbeResult{}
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
			return ProbeResult{}
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		cLen := resp.ContentLength
		if cLen < 0 {
			cLen = int64(len(bodyBytes))
		}
		sum := sha256.Sum256(bodyBytes)
		return ProbeResult{
			StatusCode: resp.StatusCode,
			ContentLen: cLen,
			BodyHash:   hex.EncodeToString(sum[:]),
			Redirect:   resp.Header.Get("Location"),
			ElapsedMs:  dur.Milliseconds(),
			OK:         true,
		}
	}
}

// DiscoverParams probes candidate query parameter names against baseURL and reports
// the ones that change the baseline response (status code, or body hash on a static page).
func DiscoverParams(ctx context.Context, opts DiscoverParamsOptions) (*DiscoverParamsResult, error) {
	if opts.BaseURL == nil {
		return nil, fmt.Errorf("base URL cannot be nil")
	}
	words := make([]string, 0, len(opts.ParamWords))
	seen := make(map[string]bool)
	for _, w := range opts.ParamWords {
		w = strings.TrimSpace(w)
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		words = append(words, w)
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("no parameter words to probe")
	}

	probeValue := strings.TrimSpace(opts.ProbeValue)
	if probeValue == "" {
		probeValue = "cybermes_probe_1"
	}
	rate := opts.RateLimit
	if rate <= 0 {
		rate = 10
	}
	throttle := time.Tick(time.Second / time.Duration(rate))
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	start := time.Now()
	probe := opts.Probe
	if probe == nil {
		probe = NewProbeFunc(ctx, FuzzOptions{
			HTTPClient:   opts.HTTPClient,
			URLValidator: opts.URLValidator,
		})
	}
	base := opts.BaseURL.String()
	first := probe(ctx, base)
	if first.Err != nil {
		return nil, first.Err
	}
	second := probe(ctx, base)
	if !first.OK || !second.OK {
		return nil, fmt.Errorf("baseline request failed for %s", base)
	}
	baseStatus, baseLen, baseHash := first.StatusCode, first.ContentLen, first.BodyHash
	// A page whose body differs between two identical baseline requests is non-static
	// (CSRF token, timestamp); for those, only a size change proves a real difference.
	baseStatic := baseHash == second.BodyHash

	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}

	res := &DiscoverParamsResult{TargetURL: base}
	for _, param := range words {
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-throttle:
		}
		probeURL := base + sep + url.QueryEscape(param) + "=" + url.QueryEscape(probeValue)
		pr := probe(ctx, probeURL)
		if pr.Err != nil {
			return nil, pr.Err
		}
		res.TotalProbed++
		if !pr.OK {
			continue
		}
		lenDiff := pr.ContentLen - baseLen
		if lenDiff < 0 {
			lenDiff = -lenDiff
		}
		changed := pr.StatusCode != baseStatus || (baseStatic && pr.BodyHash != baseHash) || (!baseStatic && pr.BodyHash != baseHash && lenDiff > 16)
		if changed {
			res.Found = append(res.Found, ParamFinding{
				Param:          param,
				URL:            probeURL,
				StatusCode:     pr.StatusCode,
				ContentLength:  pr.ContentLen,
				ResponseTimeMs: pr.ElapsedMs,
				RedirectURL:    pr.Redirect,
			})
		}
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

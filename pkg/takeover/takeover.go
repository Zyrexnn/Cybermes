package takeover

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Result is the takeover verdict for one subdomain.
type Result struct {
	Subdomain  string `json:"subdomain"`
	CNAME      string `json:"cname,omitempty"`
	Service    string `json:"service,omitempty"`
	Vulnerable bool   `json:"vulnerable"`
	StatusCode int    `json:"status_code,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	Reason     string `json:"reason"`
}

// Fingerprint resolves host's CNAME, fetches it over HTTP(S), and reports a takeover
// only when BOTH the CNAME target and the response body match a known signature.
func Fingerprint(ctx context.Context, host string, client *http.Client, target string, resolver Resolver) (*Result, error) {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" {
		return nil, fmt.Errorf("host is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("target must be an http(s) URL, got %q", target)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	res := &Result{Subdomain: host}
	if resolver != nil {
		cname, cErr := resolver.LookupCNAME(ctx, host)
		if cErr == nil && cname != "" {
			res.CNAME = strings.TrimSuffix(strings.ToLower(cname), ".")
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Cybermes-Takeover/3.5 (Authorized Security Assessment)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request to %s failed: %w", host, err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	res.StatusCode = resp.StatusCode

	sig := MatchSignature(res.CNAME, string(bodyBytes))
	if sig == nil {
		res.Reason = "no dangling-service fingerprint"
		return res, nil
	}
	res.Vulnerable = true
	res.Service = sig.Service
	res.Evidence = firstMatch(strings.ToLower(string(bodyBytes)), lowerAll(sig.BodyHas))
	res.Reason = fmt.Sprintf("CNAME points at %s and response matches a missing-resource signature", sig.Service)
	return res, nil
}

func firstMatch(body string, needles []string) string {
	for _, n := range needles {
		if n != "" && strings.Contains(body, n) {
			return n
		}
	}
	return ""
}

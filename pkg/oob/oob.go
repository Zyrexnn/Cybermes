package oob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"cybermes/pkg/scope"
)

var rfc1123LabelRe = regexp.MustCompile(`[^a-z0-9-]+`)

// OfflineMarker represents an offline OOB correlation marker and callback endpoints.
type OfflineMarker struct {
	Marker            string `json:"marker"`
	CallbackURL       string `json:"callback_url"`
	CallbackHTTP      string `json:"callback_http"`
	CallbackDNS       string `json:"callback_dns,omitempty"`
	CorrelationHeader string `json:"correlation_header"`
	NetworkSent       bool   `json:"network_sent"`
}

// Interaction represents a single observed OOB callback hit from a live interactsh/listener server.
type Interaction struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique-id"`
	FullID        string `json:"full-id,omitempty"`
	RemoteAddress string `json:"remote-address,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
	RawRequest    string `json:"raw-request,omitempty"`
}

// LiveOptions configures opt-in live OOB polling.
type LiveOptions struct {
	PollURL   string
	AuthToken string
	AllowLive bool
	Timeout   time.Duration
	Client    *http.Client
}

// LivePollResult holds parsed callback interactions from a live OOB listener.
type LivePollResult struct {
	PollURL      string        `json:"poll_url"`
	NetworkSent  bool          `json:"network_sent"`
	TotalHits    int           `json:"total_hits"`
	Interactions []Interaction `json:"interactions"`
}

// GenerateOffline creates a unique RFC 1123 compliant correlation marker and callback URLs
// without sending any outbound network requests.
func GenerateOffline(rawCallback, rawLabel string) (*OfflineMarker, error) {
	cb := strings.TrimSpace(rawCallback)
	if cb == "" {
		return nil, fmt.Errorf("callback_url is required")
	}
	if !strings.Contains(cb, "://") {
		cb = "https://" + cb
	}
	parsed, err := url.Parse(cb)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("invalid callback_url %q: expected http/https URL", rawCallback)
	}

	var randBytes [6]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return nil, fmt.Errorf("generate marker: %w", err)
	}
	randHex := hex.EncodeToString(randBytes[:])

	label := strings.ToLower(strings.TrimSpace(rawLabel))
	label = strings.ReplaceAll(label, "_", "-")
	label = rfc1123LabelRe.ReplaceAllString(label, "")
	label = strings.Trim(label, "-")
	if len(label) > 16 {
		label = strings.TrimRight(label[:16], "-")
	}

	marker := "cbm-" + randHex
	if label != "" {
		marker = fmt.Sprintf("cbm-%s-%s", label, randHex)
	}

	// Insert marker cleanly into URL path BEFORE query and fragment (OQ-08)
	httpCopy := *parsed
	basePath := strings.TrimRight(httpCopy.Path, "/")
	httpCopy.Path = basePath + "/" + marker
	callbackHTTP := httpCopy.String()

	// Only emit DNS label when host is a domain name (not an IP literal, OQ-08)
	callbackDNS := ""
	host := parsed.Hostname()
	if host != "" && net.ParseIP(host) == nil {
		callbackDNS = fmt.Sprintf("%s.%s", marker, host)
	}

	return &OfflineMarker{
		Marker:            marker,
		CallbackURL:       parsed.String(),
		CallbackHTTP:      callbackHTTP,
		CallbackDNS:       callbackDNS,
		CorrelationHeader: fmt.Sprintf("X-Correlation-ID: %s", marker),
		NetworkSent:       false,
	}, nil
}

// PollLive polls an operator-authorized interactsh-compatible HTTP endpoint.
// Requires AllowLive == true (explicit opt-in) so live OOB network calls never happen accidentally.
func PollLive(ctx context.Context, opts LiveOptions) (*LivePollResult, error) {
	if !opts.AllowLive {
		return nil, fmt.Errorf("live OOB polling requires explicit opt-in (allow_live=true)")
	}
	pollURL := strings.TrimSpace(opts.PollURL)
	if pollURL == "" {
		return nil, fmt.Errorf("poll_url is required for live OOB mode")
	}
	u, err := url.Parse(pollURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid poll_url %q", pollURL)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := opts.Client
	if client == nil {
		// Hardened DNS-pinned client that unconditionally blocks SSRF never-list IPs and redirects (C-2).
		dialer := &net.Dialer{Timeout: timeout, KeepAlive: 0}
		transport := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
				host, port, sErr := net.SplitHostPort(addr)
				if sErr != nil {
					return nil, sErr
				}
				var ips []net.IP
				if parsed := net.ParseIP(host); parsed != nil {
					ips = []net.IP{parsed}
				} else {
					resolved, rErr := net.DefaultResolver.LookupIP(dCtx, "ip", host)
					if rErr != nil {
						return nil, fmt.Errorf("OOB DNS resolution failed for %q: %w", host, rErr)
					}
					ips = resolved
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("OOB DNS returned no IPs for %q", host)
				}
				for _, ip := range ips {
					if scope.IsNeverListIP(ip) {
						return nil, fmt.Errorf("OOB SSRF blocked: resolved IP %s for %q is in never-list (loopback/private/metadata)", ip.String(), host)
					}
				}
				return dialer.DialContext(dCtx, network, net.JoinHostPort(ips[0].String(), port))
			},
		}
		client = &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Cybermes-OOB/3.5")
	if strings.TrimSpace(opts.AuthToken) != "" {
		req.Header.Set("Authorization", strings.TrimSpace(opts.AuthToken))
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OOB poll request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("OOB poll returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}

	var envelope struct {
		Data []Interaction `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("failed to parse OOB poll JSON: %w", err)
	}
	if envelope.Data == nil {
		envelope.Data = []Interaction{}
	}

	return &LivePollResult{
		PollURL:      pollURL,
		NetworkSent:  true,
		TotalHits:    len(envelope.Data),
		Interactions: envelope.Data,
	}, nil
}

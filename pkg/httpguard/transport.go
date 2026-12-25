package httpguard

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cybermes/pkg/scope"
)

type ctxKey int

const pinnedIPsKey ctxKey = 1

// Budget tracks per-target outbound request counts against scope.yaml max_requests
// and persists atomically to <rootDir>/.cybermes/budget.json when rootDir is non-empty.
type Budget struct {
	mu       sync.Mutex
	filePath string
	counts   map[string]int
}

// NewBudget initializes a thread-safe Budget, loading persisted counts if present.
func NewBudget(rootDir string) *Budget {
	b := &Budget{
		counts: make(map[string]int),
	}
	if strings.TrimSpace(rootDir) != "" {
		b.filePath = filepath.Join(rootDir, ".cybermes", "budget.json")
		b.loadLocked()
	}
	return b
}

func (b *Budget) loadLocked() {
	if b.filePath == "" {
		return
	}
	data, err := os.ReadFile(b.filePath)
	if err != nil {
		return
	}
	var loaded map[string]int
	if err := json.Unmarshal(data, &loaded); err == nil && loaded != nil {
		if b.counts == nil {
			b.counts = make(map[string]int)
		}
		for k, v := range loaded {
			if v > b.counts[k] {
				b.counts[k] = v
			}
		}
	}
}

func (b *Budget) saveLocked() {
	if b.filePath == "" {
		return
	}
	dir := filepath.Dir(b.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	data, err := json.MarshalIndent(b.counts, "", "  ")
	if err != nil {
		return
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, "budget-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	_ = os.Chmod(tmpName, 0600)
	_ = os.Rename(tmpName, b.filePath)
}

// Allow consumes one request from targetSlug's budget if maxRequests > 0 and below limit.
// When maxRequests <= 0, the budget is unbounded and always allowed.
func (b *Budget) Allow(targetSlug string, maxRequests int) (used int, allowed bool) {
	if b == nil {
		return 0, true
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	// Merge any concurrent updates from sibling processes before enforcing limit (I-5).
	b.loadLocked()

	cur := b.counts[targetSlug]
	if maxRequests > 0 && cur >= maxRequests {
		return cur, false
	}
	cur++
	b.counts[targetSlug] = cur
	b.saveLocked()
	return cur, true
}

// Used returns the current consumed request count for targetSlug.
func (b *Budget) Used(targetSlug string) int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.counts[targetSlug]
}

// RateLimiter enforces a maximum requests-per-second rate across concurrent goroutines.
type RateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	nextAt   time.Time
}

// NewRateLimiter creates a RateLimiter for rps requests/second. If rps <= 0, Wait is a no-op.
func NewRateLimiter(rps int) *RateLimiter {
	if rps <= 0 {
		return &RateLimiter{}
	}
	interval := time.Second / time.Duration(rps)
	if interval <= 0 {
		interval = time.Millisecond
	}
	return &RateLimiter{interval: interval}
}

// Wait blocks until the next rate slot or ctx cancellation.
func (r *RateLimiter) Wait(ctx context.Context) error {
	if r == nil || r.interval <= 0 {
		return nil
	}
	r.mu.Lock()
	now := time.Now()
	if r.nextAt.Before(now) {
		r.nextAt = now
	}
	waitUntil := r.nextAt
	r.nextAt = r.nextAt.Add(r.interval)
	r.mu.Unlock()

	delay := time.Until(waitUntil)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Guard enforces unified scope, restricted/allowed policy, DNS pinning, redirect re-validation,
// persistent request budget, and uniform rate limiting across all HTTP clients.
type Guard struct {
	Scope           *scope.ScopeConfig
	TargetSlug      string
	Action          string
	Budget          *Budget
	Rate            *RateLimiter
	Resolver        scope.Resolver
	FollowRedirects bool
	Audit           func(target string, allowed bool, rule, reason string)
}

func (g *Guard) emitAudit(target string, allowed bool, rule, reason string) {
	if g != nil && g.Audit != nil {
		g.Audit(target, allowed, rule, reason)
	}
}

// ValidateRequest validates target scope, restricted/allowed policy, and DNS/IP never-list rules.
func (g *Guard) ValidateRequest(ctx context.Context, rawURL, method string) (*scope.ResolvedTarget, error) {
	if g == nil {
		return nil, fmt.Errorf("httpguard: nil guard")
	}
	if g.Scope == nil {
		g.emitAudit(rawURL, false, "no_scope_config", "no scope config loaded")
		return nil, fmt.Errorf("Scope Guard Error: no scope config loaded")
	}

	reqVal := scope.ValidateRequest(rawURL, method, g.Action, g.Scope)
	if !reqVal.Allowed {
		g.emitAudit(rawURL, false, reqVal.MatchedBy, reqVal.Reason)
		return nil, fmt.Errorf("Scope Guard Violation: %s", reqVal.Reason)
	}

	resolved := scope.ResolveAndValidate(ctx, rawURL, g.Scope, g.Resolver)
	g.emitAudit(rawURL, resolved.Allowed, resolved.Rule, resolved.Reason)
	if !resolved.Allowed {
		return nil, fmt.Errorf("Scope Guard Violation: %s", resolved.Reason)
	}
	return &resolved, nil
}

// ValidateURL validates a URL for GET requests (used for pre-filtering fuzz/crawl/nuclei URLs).
func (g *Guard) ValidateURL(ctx context.Context, rawURL string) error {
	_, err := g.ValidateRequest(ctx, rawURL, "GET")
	return err
}

// ConsumeBudget consumes one request slot from the guard's persistent budget.
func (g *Guard) ConsumeBudget() (int, error) {
	if g == nil || g.Budget == nil || g.Scope == nil {
		return 0, nil
	}
	used, ok := g.Budget.Allow(g.TargetSlug, g.Scope.MaxRequests)
	if !ok {
		return used, fmt.Errorf("Request Budget Exceeded: target '%s' reached max_requests limit (%d/%d)", g.TargetSlug, used, g.Scope.MaxRequests)
	}
	return used, nil
}

type guardedRoundTripper struct {
	guard *Guard
	base  *http.Transport
}

func (rt *guardedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resolved, err := rt.guard.ValidateRequest(req.Context(), req.URL.String(), req.Method)
	if err != nil {
		return nil, err
	}
	if _, err := rt.guard.ConsumeBudget(); err != nil {
		return nil, err
	}
	if err := rt.guard.Rate.Wait(req.Context()); err != nil {
		return nil, err
	}

	cloned := req.Clone(context.WithValue(req.Context(), pinnedIPsKey, resolved.IPs))
	return rt.base.RoundTrip(cloned)
}

// Client returns an *http.Client whose transport resolves DNS once per request,
// validates all IPs against scope & never-list, pins DialContext to the validated IP,
// enforces budget & rate limiting, and re-validates every redirect hop.
func (g *Guard) Client(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 0,
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, _ := ctx.Value(pinnedIPsKey).([]net.IP)
			if len(ips) == 0 {
				// Fallback defense-in-depth if called outside RoundTrip
				res := scope.ResolveAndValidate(ctx, "http://"+net.JoinHostPort(host, port), g.Scope, g.Resolver)
				if !res.Allowed || len(res.IPs) == 0 {
					return nil, fmt.Errorf("Scope Guard Violation: %s", res.Reason)
				}
				ips = res.IPs
			}
			var lastErr error
			for _, ip := range ips {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("failed to dial pinned IP for %s", host)
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: &guardedRoundTripper{guard: g, base: transport},
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if !g.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if _, err := g.ValidateRequest(nextReq.Context(), nextReq.URL.String(), nextReq.Method); err != nil {
				return fmt.Errorf("redirect blocked by Scope Guard: %w", err)
			}
			// Prevent credential leakage on HTTPS -> HTTP downgrade
			if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && strings.EqualFold(nextReq.URL.Scheme, "http") {
				nextReq.Header.Del("Authorization")
				nextReq.Header.Del("Cookie")
			}
			return nil
		},
	}
}

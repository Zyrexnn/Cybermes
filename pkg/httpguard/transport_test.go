package httpguard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"cybermes/pkg/scope"
)

type rebindingResolver struct {
	calls atomic.Int32
	first net.IP
	next  net.IP
}

func (r *rebindingResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if r.calls.Add(1) == 1 {
		return []net.IP{r.first}, nil
	}
	return []net.IP{r.next}, nil
}

func TestGuard_DNSPinningPreventsRebinding_F04(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pinned-ok"))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := u.Port()

	// Explicitly allowlist 127.0.0.1 & rebind.example.com for this test;
	// first lookup returns 127.0.0.1 (the httptest server), second lookup returns 169.254.169.254 (rebind!).
	// Because Guard resolves ONCE per request and pins the IP in DialContext, the resolver is only called once
	// and never touches the rebind IP.
	cfg := &scope.ScopeConfig{
		Targets: []string{"rebind.example.com", "127.0.0.1"},
	}
	res := &rebindingResolver{
		first: net.ParseIP("127.0.0.1"),
		next:  net.ParseIP("169.254.169.254"),
	}

	g := &Guard{
		Scope:      cfg,
		TargetSlug: "rebind_test",
		Resolver:   res,
	}
	client := g.Client(5 * time.Second)
	resp, err := client.Get("http://rebind.example.com:" + port + "/test")
	if err != nil {
		t.Fatalf("expected pinned first IP request to succeed, got: %v", err)
	}
	_ = resp.Body.Close()

	if calls := res.calls.Load(); calls != 1 {
		t.Errorf("F-04 DNS rebinding risk: expected exactly 1 DNS lookup per request, got %d", calls)
	}

	// Second request sees the rebind IP (169.254.169.254) and MUST be blocked!
	resp2, err := client.Get("http://rebind.example.com:" + port + "/test")
	if err == nil {
		_ = resp2.Body.Close()
		t.Fatalf("expected request resolving to 169.254.169.254 to be blocked")
	}
}

func TestGuard_BlocksRedirectToLoopback_F04(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.example.com/admin", http.StatusFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	// Scope allows *.example.com (NOT 127.0.0.1), but evil.example.com resolves to 127.0.0.1.
	cfg := &scope.ScopeConfig{
		Targets: []string{"start.example.com", "evil.example.com", "127.0.0.1"},
	}
	// Make evil.example.com resolve to metadata IP 169.254.169.254
	res := &staticResolver{
		records: map[string][]net.IP{
			"start.example.com": {net.ParseIP("127.0.0.1")},
			"evil.example.com":  {net.ParseIP("169.254.169.254")},
		},
	}

	g := &Guard{
		Scope:           cfg,
		TargetSlug:      "redir_test",
		Resolver:        res,
		FollowRedirects: true,
	}
	client := g.Client(5 * time.Second)
	resp, err := client.Get("http://start.example.com:" + u.Port() + "/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected redirect to metadata IP to be blocked")
	}
}

type staticResolver struct {
	records map[string][]net.IP
}

func (s *staticResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if ips, ok := s.records[host]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

func TestBudget_PersistsAcrossRestarts_F11(t *testing.T) {
	root := t.TempDir()
	b1 := NewBudget(root)
	used, ok := b1.Allow("acme", 2)
	if !ok || used != 1 {
		t.Fatalf("expected used=1 ok=true, got %d %v", used, ok)
	}
	used, ok = b1.Allow("acme", 2)
	if !ok || used != 2 {
		t.Fatalf("expected used=2 ok=true, got %d %v", used, ok)
	}

	// Simulate server restart by loading a fresh Budget from the same rootDir
	b2 := NewBudget(root)
	used, ok = b2.Allow("acme", 2)
	if ok || used != 2 {
		t.Fatalf("F-11 regression: persisted budget must block 3rd request after restart, got used=%d ok=%v", used, ok)
	}
}

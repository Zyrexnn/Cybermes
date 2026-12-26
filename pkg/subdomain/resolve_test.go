package subdomain

import (
	"context"
	"net"
	"os"
	"testing"
)

// stubDNS answers CNAME/A lookups from a table; no real DNS in tests.
type stubDNS struct {
	cname map[string]string
	a     map[string][]net.IP
}

func (s stubDNS) LookupCNAME(ctx context.Context, host string) (string, error) {
	if v, ok := s.cname[host]; ok {
		return v, nil
	}
	return "", os.ErrNotExist
}

func (s stubDNS) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if v, ok := s.a[host]; ok {
		return v, nil
	}
	return nil, os.ErrNotExist
}

func TestResolveRecords_FillsCNAMEAndIPs(t *testing.T) {
	resolver := stubDNS{
		cname: map[string]string{"api.acme.com": "api.acme.com.s3.amazonaws.com"},
		a:     map[string][]net.IP{"www.acme.com": {net.ParseIP("203.0.113.10")}},
	}
	records := ResolveRecords(context.Background(), resolver, []string{"api.acme.com", "www.acme.com"})
	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
	if records[0].Host != "api.acme.com" || records[0].CNAME != "api.acme.com.s3.amazonaws.com" {
		t.Errorf("expected CNAME for api.acme.com, got %+v", records[0])
	}
	if len(records[0].IPs) != 0 {
		t.Errorf("CNAME-only host should report no direct A records here, got %+v", records[0].IPs)
	}
	if len(records[1].IPs) != 1 || records[1].IPs[0] != "203.0.113.10" {
		t.Errorf("expected resolved IP for www.acme.com, got %+v", records[1])
	}
}

func TestResolveRecords_SkipsFailuresWithoutFailingWholeRun(t *testing.T) {
	calls := 0
	resolver := &countingDNS{calls: &calls, a: map[string][]net.IP{"ok.acme.com": {net.ParseIP("198.51.100.7")}}}
	records := ResolveRecords(context.Background(), resolver, []string{"ok.acme.com", "broken.acme.com", ""})
	if len(records) != 2 {
		t.Fatalf("expected 2 records (empty host skipped), got %d", len(records))
	}
	if records[0].Host != "ok.acme.com" || len(records[0].IPs) != 1 {
		t.Errorf("expected resolved host first, got %+v", records)
	}
	if records[1].Host != "broken.acme.com" || records[1].Reason == "" {
		t.Errorf("unresolvable host must carry a reason, got %+v", records[1])
	}
}

type countingDNS struct {
	calls *int
	a     map[string][]net.IP
}

func (c *countingDNS) LookupCNAME(ctx context.Context, host string) (string, error) {
	*c.calls++
	return "", os.ErrNotExist
}

func (c *countingDNS) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	*c.calls++
	if v, ok := c.a[host]; ok {
		return v, nil
	}
	return nil, os.ErrNotExist
}

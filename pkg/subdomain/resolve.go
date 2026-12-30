package subdomain

import (
	"context"
	"net"
	"strings"

	"cybermes/pkg/takeover"
)

// DNSRecord is the resolved DNS state of one host.
type DNSRecord struct {
	Host   string   `json:"host"`
	CNAME  string   `json:"cname,omitempty"`
	IPs    []string `json:"ips,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// ResolveRecords resolves CNAME and A/AAAA records for each host, reusing the
// takeover.DNS resolver interface so exactly one DNS implementation exists.
// A host that fails to resolve is reported with a reason instead of aborting the run.
func ResolveRecords(ctx context.Context, resolver takeover.Resolver, hosts []string) []DNSRecord {
	if resolver == nil {
		resolver = netDefaultResolver{}
	}
	seen := make(map[string]bool)
	var records []DNSRecord
	for _, raw := range hosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true

		rec := DNSRecord{Host: host}
		if cname, err := resolver.LookupCNAME(ctx, host); err == nil && cname != "" {
			rec.CNAME = strings.TrimSuffix(strings.ToLower(cname), ".")
		}
		if ips, err := resolver.LookupIP(ctx, "ip", host); err == nil {
			for _, ip := range ips {
				rec.IPs = append(rec.IPs, ip.String())
			}
		}
		if rec.CNAME == "" && len(rec.IPs) == 0 {
			rec.Reason = "no CNAME or IP record resolved"
		}
		records = append(records, rec)
	}
	return records
}

// netDefaultResolver adapts the stdlib resolver to the takeover.Resolver interface.
type netDefaultResolver struct{}

func (netDefaultResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

func (netDefaultResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

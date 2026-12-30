// Package takeover detects subdomain takeover risk: a dangling CNAME pointing at a
// hosted service whose fingerprint shows the resource no longer exists.
package takeover

import (
	"context"
	"errors"
	"net"
	"strings"
)

var errNoRecord = errors.New("takeover: no DNS record")

// Resolver abstracts DNS lookups so tests never touch the real network.
type Resolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// Signature matches one hosted service's "resource missing" response.
type Signature struct {
	Service  string   `json:"service"`
	CNAMEHas []string `json:"-"`
	BodyHas  []string `json:"body_contains"`
	Statuses []int    `json:"statuses,omitempty"`
}

// signatures is the built-in fingerprint table for claimable hosted services.
var signatures = []Signature{
	{Service: "AWS S3", CNAMEHas: []string{".s3.amazonaws.com", ".s3-website", ".s3.", "amazonaws.com"}, BodyHas: []string{"NoSuchBucket", "The specified bucket does not exist"}, Statuses: []int{404}},
	{Service: "Heroku", CNAMEHas: []string{".herokuapp.com", ".herokudns.com"}, BodyHas: []string{"No such app", "There's no app here", "herokucdn.com/error-pages/no-such-app.html"}},
	{Service: "GitHub Pages", CNAMEHas: []string{".github.io"}, BodyHas: []string{"There isn't a GitHub Pages site here.", "For GitHub Pages documentation"}},
	{Service: "Shopify", CNAMEHas: []string{".myshopify.com", ".shopifysvc.com"}, BodyHas: []string{"Sorry, this shop is currently unavailable.", "Only one step left!"}},
	{Service: "Azure", CNAMEHas: []string{".cloudapp.net", ".azurewebsites.net", ".trafficmanager.net", ".blob.core.windows.net"}, BodyHas: []string{"NoSuchBucket"}, Statuses: []int{404}},
	{Service: "Fastly", CNAMEHas: []string{".fastly.net"}, BodyHas: []string{"Fastly error: unknown domain"}},
	{Service: "Pantheon", CNAMEHas: []string{".pantheonsite.io", ".pantheon.io"}, BodyHas: []string{"404 error unknown site"}},
	{Service: "Read the Docs", CNAMEHas: []string{".readthedocs.io"}, BodyHas: []string{"unknown instance"}},
}

// MatchSignature returns the signature matching a CNAME target and response body,
// or nil when the subdomain is not a takeover candidate.
func MatchSignature(cname, body string) *Signature {
	cname = strings.ToLower(strings.TrimSpace(cname))
	bodyLower := strings.ToLower(body)
	for i := range signatures {
		sig := signatures[i]
		if !containsAny(cname, sig.CNAMEHas) {
			continue
		}
		if containsAny(bodyLower, lowerAll(sig.BodyHas)) {
			return &sig
		}
	}
	return nil
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// Package redirect tests for open redirects by injecting nonce-tagged canary URLs
// into redirect parameters and inspecting the Location header of the response.
package redirect

import (
	"net/url"
	"strings"
)

// Payload is one canary value to inject into a redirect parameter.
type Payload struct {
	Kind  string
	Value string
}

// Outcome is what one probe returned.
type Outcome struct {
	Param      string
	Payload    string
	StatusCode int
	Location   string
}

// Finding is one confirmed open-redirect class.
type Finding struct {
	Param    string `json:"param"`
	Payload  string `json:"payload"`
	Kind     string `json:"kind"`
	Location string `json:"location"`
	Strength string `json:"strength"`
}

// Result summarizes an open-redirect run.
type Result struct {
	Confirmed bool      `json:"confirmed"`
	Tested    int       `json:"tested"`
	Findings  []Finding `json:"findings"`
}

// canaryHost is the host every payload points at. The ".example" TLD is reserved
// and can never resolve, so a match cannot be a legitimate destination.
func canaryHost(nonce string) string { return "cybermes-" + nonce + ".example" }

// PayloadsFor builds the canary payload shapes for one nonce.
func PayloadsFor(nonce string) []Payload {
	host := canaryHost(nonce)
	return []Payload{
		{Kind: "absolute", Value: "https://" + host + "/steal"},
		{Kind: "protocol-relative", Value: "//" + host + "/steal"},
		{Kind: "backslash", Value: "https://acme.test\\@" + host + "/steal"},
	}
}

// DefaultParams lists the query parameters commonly used for redirect targets.
func DefaultParams() []string {
	return []string{
		"url", "next", "redirect", "redirect_url", "redirect_uri", "return",
		"return_url", "returnUrl", "rurl", "dest", "destination", "continue",
		"target", "redir", "goto", "out", "view", "to", "link", "location",
	}
}

// Evaluate inspects each outcome and confirms only when the response redirects
// (3xx) to a URL whose host is the canary. The canary merely appearing as a query
// value on the same host is not an open redirect.
func Evaluate(payloads []Payload, outcomes []Outcome) Result {
	validPayloads := make(map[string]string, len(payloads))
	for _, p := range payloads {
		validPayloads[p.Value] = p.Kind
	}
	res := Result{Tested: len(outcomes)}
	for _, o := range outcomes {
		if o.StatusCode < 300 || o.StatusCode >= 400 {
			continue
		}
		if o.Location == "" {
			continue
		}
		kind, ok := classify(o.Payload, o.Location)
		if !ok {
			continue
		}
		res.Confirmed = true
		res.Findings = append(res.Findings, Finding{
			Param:    o.Param,
			Payload:  o.Payload,
			Kind:     kind,
			Location: o.Location,
			Strength: "strong",
		})
	}
	return res
}

// classify reports whether the Location is a redirect to the payload's canary host.
func classify(payload, location string) (string, bool) {
	wantHost := hostOf(payload)
	if wantHost == "" {
		return "", false
	}
	locHost := hostOf(location)
	if locHost != "" && strings.EqualFold(locHost, wantHost) {
		if strings.HasPrefix(strings.TrimSpace(location), "//") {
			return "protocol-relative", true
		}
		return "absolute", true
	}
	// Backslash trick: "https://acme.test\@canary/steal" — browsers treat everything
	// before "@" as userinfo, so the real host is the canary.
	if strings.Contains(location, "\\@") || strings.Contains(location, "@"+wantHost) {
		return "backslash", true
	}
	return "", false
}

func hostOf(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	value = strings.ReplaceAll(value, "\\", "/")
	if strings.HasPrefix(value, "//") {
		value = "https:" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return u.Hostname()
}

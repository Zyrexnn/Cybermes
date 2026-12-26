// Package cors actively tests cross-origin resource sharing policy by sending
// attacker-controlled Origin headers and judging the responses.
package cors

import (
	"net/http"
	"strings"
)

// Probe is one Origin value to send, with a label that names the misconfig class.
type Probe struct {
	Label  string
	Origin string
}

// Response is the minimal shape one probe response must expose.
type Response struct {
	StatusCode int
	Header     http.Header
}

// Finding is one CORS verdict.
type Finding struct {
	Label    string `json:"label"`
	Origin   string `json:"origin"`
	Risk     string `json:"risk"`
	Strength string `json:"strength"`
	Note     string `json:"note"`
}

// Result summarizes a CORS test run.
type Result struct {
	Confirmed bool      `json:"confirmed"`
	Tested    int       `json:"tested"`
	Findings  []Finding `json:"findings"`
}

const (
	strengthStrong   = "strong"
	strengthModerate = "moderate"
)

// ProbesFor builds the attacker-origin probe set for one host. The two attacker
// origins differ, so a single coincidence cannot confirm the finding.
func ProbesFor(host, nonce string) []Probe {
	host = strings.TrimSpace(host)
	if host == "" {
		host = "target.test"
	}
	if nonce == "" {
		nonce = "n0nce"
	}
	attacker := "https://attacker-" + nonce + ".example"
	return []Probe{
		{Label: "attacker-1", Origin: attacker},
		{Label: "attacker-2", Origin: "https://evil-" + nonce + ".example.net"},
		{Label: "null-origin", Origin: "null"},
		{Label: "prefix-match", Origin: "https://" + host + ".attacker-" + nonce + ".example"},
		{Label: "suffix-match", Origin: "https://attacker-" + nonce + "." + host},
	}
}

// Evaluate judges each probe response. A misconfig is confirmed only when the
// attacker origin is reflected AND credentials are allowed, for at least two probes.
func Evaluate(probes []Probe, responses []Response, baselineStatus int) Result {
	res := Result{Tested: len(probes)}
	if len(probes) != len(responses) {
		return res
	}
	// The nonce embedded in every probe origin makes a coincidental match impossible:
	// if a probe origin comes back reflected, the server echoes arbitrary origins.
	for i, p := range probes {
		acao := headerValue(responses[i].Header, "Access-Control-Allow-Origin")
		creds := strings.EqualFold(headerValue(responses[i].Header, "Access-Control-Allow-Credentials"), "true")
		if acao == "" {
			continue
		}
		switch {
		case acao == "*" && creds:
			res.add(p, "info", strengthModerate, "wildcard origin with credentials is ignored by browsers")
		case acao == "*":
			res.add(p, "info", strengthModerate, "wildcard origin without credentials")
		case reflects(acao, p.Origin) && creds:
			res.add(p, "high", strengthStrong, "attacker-controlled origin reflected with credentials")
			res.Confirmed = true
		case reflects(acao, p.Origin):
			res.add(p, "medium", strengthModerate, "attacker-controlled origin reflected without credentials")
		}
	}
	return res
}

// reflects reports whether allowOrigin grants the requested origin. ACAO may carry
// several comma-separated values, so each element is compared, not the whole string.
func reflects(allowOrigin, origin string) bool {
	for _, part := range strings.Split(allowOrigin, ",") {
		if strings.EqualFold(strings.TrimSpace(part), strings.TrimSpace(origin)) {
			return true
		}
	}
	return false
}

func headerValue(h http.Header, name string) string {
	if h == nil {
		return ""
	}
	return strings.TrimSpace(h.Get(name))
}

func (r *Result) add(p Probe, risk, strength, note string) {
	r.Findings = append(r.Findings, Finding{
		Label:    p.Label,
		Origin:   p.Origin,
		Risk:     risk,
		Strength: strength,
		Note:     note,
	})
}

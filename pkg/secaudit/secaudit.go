// Package secaudit scores the passive security posture of one HTTP response:
// missing security headers, cookie attribute flags, and CORS header exposure.
package secaudit

import (
	"strings"
)

// securityHeaders are the response headers a hardened app is expected to send.
// HSTS is only meaningful over TLS, so it is scored only for https.
var securityHeaders = []string{
	"Content-Security-Policy",
	"X-Content-Type-Options",
	"X-Frame-Options",
	"Referrer-Policy",
	"Permissions-Policy",
	"Strict-Transport-Security",
}

// HeaderScore summarizes which expected security headers are absent.
type HeaderScore struct {
	Present []string `json:"present"`
	Missing []string `json:"missing"`
}

// MissingNames returns the list of expected-but-absent header names.
func (h HeaderScore) MissingNames() []string { return h.Missing }

// ScoreHeaders compares the response headers against the expected set.
func ScoreHeaders(scheme string, headers map[string]string) HeaderScore {
	has := make(map[string]bool, len(headers))
	for k := range headers {
		has[strings.ToLower(strings.TrimSpace(k))] = true
	}
	var score HeaderScore
	for _, want := range securityHeaders {
		if want == "Strict-Transport-Security" && !strings.EqualFold(scheme, "https") {
			continue
		}
		if has[strings.ToLower(want)] {
			score.Present = append(score.Present, want)
		} else {
			score.Missing = append(score.Missing, want)
		}
	}
	return score
}

// CookieAudit reports one cookie's missing protective attributes.
type CookieAudit struct {
	Name         string          `json:"name"`
	FlagsMissing map[string]bool `json:"flags_missing"`
	SameSite     string          `json:"same_site,omitempty"`
	Token        TokenStrength   `json:"token"`
}

// AuditCookies reports missing Secure/HttpOnly/SameSite for each raw Set-Cookie value.
// Secure is only flagged over https, since plain http cannot set it.
func AuditCookies(setCookieValues []string, scheme string) []CookieAudit {
	var out []CookieAudit
	for _, raw := range setCookieValues {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		parts := strings.Split(raw, ";")
		nameValue := strings.SplitN(parts[0], "=", 2)
		name := strings.TrimSpace(nameValue[0])
		if name == "" {
			continue
		}
		entry := CookieAudit{Name: name, FlagsMissing: map[string]bool{}}
		if len(nameValue) == 2 {
			entry.Token = AssessToken(nameValue[1])
		}
		for _, p := range parts[1:] {
			attr := strings.TrimSpace(p)
			lower := strings.ToLower(attr)
			switch {
			case lower == "secure":
				entry.FlagsMissing["Secure"] = false
			case lower == "httponly":
				entry.FlagsMissing["HttpOnly"] = false
			case strings.HasPrefix(lower, "samesite"):
				entry.FlagsMissing["SameSite"] = false
				if idx := strings.Index(attr, "="); idx >= 0 {
					entry.SameSite = strings.TrimSpace(attr[idx+1:])
				}
			}
		}
		if _, seen := entry.FlagsMissing["Secure"]; !seen && strings.EqualFold(scheme, "https") {
			entry.FlagsMissing["Secure"] = true
		}
		if _, seen := entry.FlagsMissing["HttpOnly"]; !seen {
			entry.FlagsMissing["HttpOnly"] = true
		}
		if _, seen := entry.FlagsMissing["SameSite"]; !seen {
			entry.FlagsMissing["SameSite"] = true
		}
		out = append(out, entry)
	}
	return out
}

// CORSObservation is a passive read of CORS response headers.
type CORSObservation struct {
	AllowOrigin      string `json:"allow_origin,omitempty"`
	AllowCredentials string `json:"allow_credentials,omitempty"`
	Risk             string `json:"risk,omitempty"`
	Note             string `json:"note,omitempty"`
}

// AssessCORS classifies CORS exposure from response headers alone. A helpful
// misconfiguration (reflected arbitrary origin with credentials) is high risk;
// wildcard with credentials is informational because browsers ignore it.
func AssessCORS(headers map[string]string, requestOrigin string) CORSObservation {
	get := func(name string) string {
		for k, v := range headers {
			if strings.EqualFold(k, name) {
				return v
			}
		}
		return ""
	}
	origin := strings.TrimSpace(get("Access-Control-Allow-Origin"))
	if origin == "" {
		return CORSObservation{}
	}
	obs := CORSObservation{
		AllowOrigin:      origin,
		AllowCredentials: get("Access-Control-Allow-Credentials"),
	}
	creds := strings.EqualFold(strings.TrimSpace(obs.AllowCredentials), "true")
	switch {
	case origin == "*" && creds:
		obs.Risk = "info"
		obs.Note = "wildcard origin with credentials is ignored by browsers"
	case origin == "*":
		obs.Risk = "info"
		obs.Note = "wildcard origin without credentials"
	case creds && requestOrigin != "" && strings.EqualFold(origin, requestOrigin):
		obs.Risk = "high"
		obs.Note = "arbitrary origin reflected with credentials"
	case creds:
		obs.Risk = "medium"
		obs.Note = "credentials allowed; verify origin validation"
	default:
		obs.Risk = "info"
		obs.Note = "CORS header present without credentials"
	}
	return obs
}

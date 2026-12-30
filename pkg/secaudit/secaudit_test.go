package secaudit

import (
	"testing"
)

func TestScoreHeaders_ReportsMissingAndPresent(t *testing.T) {
	headers := map[string]string{
		"Strict-Transport-Security": "max-age=31536000",
		"X-Content-Type-Options":    "nosniff",
		"Content-Type":              "text/html",
	}
	rep := ScoreHeaders("https", headers)
	missing := rep.MissingNames()
	if !contains(missing, "Content-Security-Policy") {
		t.Errorf("expected CSP reported as missing, got %v", missing)
	}
	if !contains(missing, "X-Frame-Options") {
		t.Errorf("expected X-Frame-Options reported as missing, got %v", missing)
	}
	if contains(missing, "Strict-Transport-Security") {
		t.Errorf("HSTS is present and must not be listed missing, got %v", missing)
	}
	if contains(missing, "X-Content-Type-Options") {
		t.Errorf("X-Content-Type-Options is present and must not be listed missing, got %v", missing)
	}
}

func TestScoreHeaders_HSTSOnlyFlaggedOnHTTPS(t *testing.T) {
	headers := map[string]string{"X-Content-Type-Options": "nosniff"}
	overPlain := ScoreHeaders("http", headers)
	if contains(overPlain.MissingNames(), "Strict-Transport-Security") {
		t.Error("HSTS must not be required on plain http")
	}
	overTLS := ScoreHeaders("https", headers)
	if !contains(overTLS.MissingNames(), "Strict-Transport-Security") {
		t.Error("HSTS must be required on https")
	}
}

func TestAuditCookies_FlagsMissingAttributes(t *testing.T) {
	raw := []string{
		"session=abc; Path=/",
		"SID=def; Path=/; Secure; HttpOnly; SameSite=Lax",
	}
	rep := AuditCookies(raw, "https")
	if len(rep) != 2 {
		t.Fatalf("expected 2 cookie audit entries, got %d", len(rep))
	}
	if !rep[0].FlagsMissing["Secure"] || !rep[0].FlagsMissing["HttpOnly"] || !rep[0].FlagsMissing["SameSite"] {
		t.Errorf("session cookie lacks flags, got %+v", rep[0])
	}
	if rep[1].FlagsMissing["Secure"] || rep[1].FlagsMissing["HttpOnly"] || rep[1].FlagsMissing["SameSite"] {
		t.Errorf("SID cookie has all flags, got %+v", rep[1])
	}
}

func TestAssessCORS_FlagsReflectedOriginWithCredentials(t *testing.T) {
	headers := map[string]string{
		"Access-Control-Allow-Origin":      "https://app.acme.test",
		"Access-Control-Allow-Credentials": "true",
	}
	obs := AssessCORS(headers, "https://app.acme.test")
	if obs.Risk != "high" {
		t.Errorf("reflected origin + credentials must be high risk, got %+v", obs)
	}
}

func TestAssessCORS_WildcardWithCredentialsIsInformational(t *testing.T) {
	headers := map[string]string{
		"Access-Control-Allow-Origin":      "*",
		"Access-Control-Allow-Credentials": "true",
	}
	// Browsers ignore "*" when credentials are requested, so this is not exploitable.
	obs := AssessCORS(headers, "https://app.acme.test")
	if obs.Risk != "info" {
		t.Errorf("wildcard + credentials is browser-ignored, expected info, got %+v", obs)
	}
}

func TestAssessCORS_NoHeadersIsNone(t *testing.T) {
	if obs := AssessCORS(map[string]string{}, "https://app.acme.test"); obs.Risk != "" {
		t.Errorf("no CORS headers should produce no risk, got %+v", obs)
	}
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

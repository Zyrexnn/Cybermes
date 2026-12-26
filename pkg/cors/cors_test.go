package cors

import (
	"net/http"
	"strings"
	"testing"
)

func hdr(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

func resp(acao, acac string) http.Header {
	h := http.Header{}
	if acao != "" {
		h.Set("Access-Control-Allow-Origin", acao)
	}
	if acac != "" {
		h.Set("Access-Control-Allow-Credentials", acac)
	}
	return h
}

func TestProbesFor_CoversTheStandardMisconfigClasses(t *testing.T) {
	probes := ProbesFor("acme.test", "ab12cd")
	if len(probes) < 5 {
		t.Fatalf("expected attacker/null/prefix/suffix probes, got %d: %+v", len(probes), probes)
	}
	var labels []string
	for _, p := range probes {
		labels = append(labels, p.Label)
	}
	for _, want := range []string{"attacker-1", "attacker-2", "null-origin", "prefix-match", "suffix-match"} {
		if !contains(labels, want) {
			t.Errorf("expected probe %q, got %v", want, labels)
		}
	}
	// The two attacker origins must differ so a single accidental match cannot confirm.
	seen := map[string]bool{}
	for _, p := range probes {
		if !strings.Contains(p.Origin, "ab12cd") && p.Origin != "null" {
			t.Errorf("probe origin must embed the nonce, got %q", p.Origin)
		}
		seen[p.Origin] = true
	}
	if len(seen) != len(probes) {
		t.Errorf("probe origins must be distinct, got %v", seen)
	}
}

func TestEvaluate_ConfirmsCredentialedReflectionOfDistinctOrigins(t *testing.T) {
	probes := ProbesFor("acme.test", "ab12cd")
	responses := make([]Response, len(probes))
	for i, p := range probes {
		if p.Label == "attacker-1" || p.Label == "attacker-2" || p.Label == "null-origin" {
			responses[i] = Response{StatusCode: 200, Header: resp(p.Origin, "true")}
			continue
		}
		responses[i] = Response{StatusCode: 200, Header: resp("", "")}
	}
	res := Evaluate(probes, responses, 200)
	if !res.Confirmed {
		t.Fatalf("reflected arbitrary origins with credentials must confirm, got %+v", res)
	}
	if res.Findings[0].Risk != "high" || res.Findings[0].Strength != "strong" {
		t.Errorf("expected high/strong finding, got %+v", res.Findings[0])
	}
}

func TestEvaluate_ReflectionWithoutCredentialsIsMediumNotConfirmed(t *testing.T) {
	probes := ProbesFor("acme.test", "ab12cd")
	responses := make([]Response, len(probes))
	for i, p := range probes {
		if p.Label == "attacker-1" || p.Label == "attacker-2" {
			responses[i] = Response{StatusCode: 200, Header: resp(p.Origin, "")}
			continue
		}
		responses[i] = Response{StatusCode: 200, Header: resp("", "")}
	}
	res := Evaluate(probes, responses, 200)
	if res.Confirmed {
		t.Errorf("reflection without credentials is not exploitable, must not confirm: %+v", res)
	}
	if len(res.Findings) == 0 || res.Findings[0].Risk != "medium" {
		t.Errorf("expected a medium finding for reflected origin, got %+v", res.Findings)
	}
}

func TestEvaluate_WildcardWithCredentialsIsInformational(t *testing.T) {
	probes := ProbesFor("acme.test", "ab12cd")
	responses := make([]Response, len(probes))
	for i := range probes {
		responses[i] = Response{StatusCode: 200, Header: resp("*", "true")}
	}
	res := Evaluate(probes, responses, 200)
	if res.Confirmed {
		t.Errorf("wildcard with credentials is browser-ignored, must not confirm: %+v", res)
	}
	for _, f := range res.Findings {
		if f.Risk != "info" {
			t.Errorf("expected info risk for wildcard, got %+v", res.Findings)
		}
	}
}

func TestEvaluate_PrefixAndSuffixMatchWeaknessConfirmWithCredentials(t *testing.T) {
	probes := ProbesFor("acme.test", "ab12cd")
	for _, label := range []string{"prefix-match", "suffix-match"} {
		responses := make([]Response, len(probes))
		for i, p := range probes {
			if p.Label == label {
				responses[i] = Response{StatusCode: 200, Header: resp(p.Origin, "true")}
				continue
			}
			responses[i] = Response{StatusCode: 200, Header: resp("", "")}
		}
		res := Evaluate(probes, responses, 200)
		if !res.Confirmed {
			t.Errorf("%s reflected with credentials must confirm, got %+v", label, res)
		}
	}
}

func TestEvaluate_NoCORSHeadersIsClean(t *testing.T) {
	probes := ProbesFor("acme.test", "ab12cd")
	responses := make([]Response, len(probes))
	for i := range probes {
		responses[i] = Response{StatusCode: 200, Header: resp("", "")}
	}
	if res := Evaluate(probes, responses, 200); res.Confirmed || len(res.Findings) != 0 {
		t.Errorf("absent CORS headers means no finding, got %+v", res)
	}
}

func TestEvaluate_MultiValueACAOWithReflectionMatches(t *testing.T) {
	probes := ProbesFor("acme.test", "ab12cd")
	responses := make([]Response, len(probes))
	for i, p := range probes {
		if p.Label == "attacker-1" {
			responses[i] = Response{StatusCode: 200, Header: hdr("Access-Control-Allow-Origin", "https://legit.acme.test, "+p.Origin, "Access-Control-Allow-Credentials", "true")}
		}
	}
	res := Evaluate(probes, responses, 200)
	if !res.Confirmed {
		t.Errorf("reflected origin inside a multi-value ACAO must confirm, got %+v", res)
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

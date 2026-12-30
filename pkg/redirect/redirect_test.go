package redirect

import (
	"strings"
	"testing"
)

func TestPayloadsFor_UseNonceHost(t *testing.T) {
	payloads := PayloadsFor("ab12cd")
	if len(payloads) < 2 {
		t.Fatalf("expected several payload shapes, got %d", len(payloads))
	}
	for _, p := range payloads {
		if !strings.Contains(p.Value, "ab12cd") {
			t.Errorf("payload %q must embed the nonce", p.Value)
		}
	}
}

func TestDefaultParams_CoverCommonRedirectNames(t *testing.T) {
	params := DefaultParams()
	for _, want := range []string{"url", "next", "redirect", "redirect_uri", "return", "dest", "continue", "target"} {
		if !contains(params, want) {
			t.Errorf("expected default param %q, got %v", want, params)
		}
	}
}

func TestEvaluate_ConfirmsAbsoluteLocationToCanary(t *testing.T) {
	payloads := PayloadsFor("ab12cd")
	res := Evaluate(payloads, []Outcome{
		{Param: "next", Payload: payloads[0].Value, StatusCode: 302, Location: "https://cybermes-ab12cd.example/steal"},
	})
	if !res.Confirmed {
		t.Fatalf("absolute redirect to canary must confirm, got %+v", res)
	}
	if res.Findings[0].Kind != "absolute" || res.Findings[0].Param != "next" {
		t.Errorf("unexpected finding %+v", res.Findings[0])
	}
}

func TestEvaluate_ConfirmsProtocolRelativeLocation(t *testing.T) {
	payloads := PayloadsFor("ab12cd")
	res := Evaluate(payloads, []Outcome{
		{Param: "url", Payload: payloads[0].Value, StatusCode: 301, Location: "//cybermes-ab12cd.example/"},
	})
	if !res.Confirmed || res.Findings[0].Kind != "protocol-relative" {
		t.Errorf("protocol-relative redirect to canary must confirm, got %+v", res)
	}
}

func TestEvaluate_IgnoresSameSiteRedirect(t *testing.T) {
	payloads := PayloadsFor("ab12cd")
	res := Evaluate(payloads, []Outcome{
		{Param: "next", Payload: payloads[0].Value, StatusCode: 302, Location: "https://acme.test/login"},
	})
	if res.Confirmed {
		t.Errorf("same-site redirect must not confirm, got %+v", res)
	}
}

func TestEvaluate_IgnoresLocationEchoWithoutRedirect(t *testing.T) {
	payloads := PayloadsFor("ab12cd")
	res := Evaluate(payloads, []Outcome{
		{Param: "next", Payload: payloads[0].Value, StatusCode: 200, Location: "https://cybermes-ab12cd.example/"},
	})
	if res.Confirmed {
		t.Errorf("a 200 with a Location header is not a redirect, got %+v", res)
	}
}

func TestEvaluate_ReflectionInBodyIsNotRedirect(t *testing.T) {
	payloads := PayloadsFor("ab12cd")
	// Body echoing the payload is not a redirect; Evaluate only reads Location.
	res := Evaluate(payloads, []Outcome{
		{Param: "next", Payload: payloads[0].Value, StatusCode: 200},
	})
	if res.Confirmed {
		t.Errorf("body reflection must not confirm, got %+v", res)
	}
}

func TestEvaluate_RejectsCanaryInQueryOnly(t *testing.T) {
	payloads := PayloadsFor("ab12cd")
	res := Evaluate(payloads, []Outcome{
		{Param: "next", Payload: payloads[0].Value, StatusCode: 302, Location: "https://acme.test/?ref=cybermes-ab12cd.example"},
	})
	if res.Confirmed {
		t.Errorf("canary appearing as a query value on the same host is not an open redirect, got %+v", res)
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

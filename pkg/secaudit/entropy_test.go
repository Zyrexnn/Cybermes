package secaudit

import (
	"math"
	"testing"
)

func TestShannonEntropy_BitsPerSymbol(t *testing.T) {
	// A single repeated symbol carries no information.
	if got := ShannonEntropy("aaaa"); got != 0 {
		t.Errorf("repeated symbols have zero entropy, got %v", got)
	}
	// Two equally likely symbols = 1 bit each.
	if got := ShannonEntropy("abab"); math.Abs(got-1.0) > 0.001 {
		t.Errorf("two equal symbols give 1 bit/symbol, got %v", got)
	}
	// Hex-looking random string should sit well above the predictable threshold.
	randomish := "9f3a7c1e5b8d42a6"
	if got := ShannonEntropy(randomish); got < 3.0 {
		t.Errorf("random hex should exceed 3 bits/symbol, got %v", got)
	}
}

func TestAssessToken_PredictabilitySignals(t *testing.T) {
	cases := []struct {
		name  string
		value string
		weak  bool
	}{
		{"sequential", "123456789", true},
		{"short-numeric", "4291", true},
		{"low-entropy-hex", "aaaaaaaaaaaaaaaa", true},
		{"random-hex", "9f3a7c1e5b8d42a6", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AssessToken(tc.value)
			if got.Weak != tc.weak {
				t.Errorf("AssessToken(%q) weak=%v, want %v (%+v)", tc.value, got.Weak, tc.weak, got)
			}
		})
	}
}

func TestAssessToken_EmptyValueIsNotJudged(t *testing.T) {
	if got := AssessToken(""); got.Weak || got.Reason != "" {
		t.Errorf("empty value must not be judged, got %+v", got)
	}
}

func TestAuditCookies_AddsTokenStrength(t *testing.T) {
	rep := AuditCookies([]string{
		"session=9f3a7c1e5b8d42a6; Secure; HttpOnly; SameSite=Lax",
		"uid=1234; Path=/",
	}, "https")
	if len(rep) != 2 {
		t.Fatalf("expected two entries, got %d", len(rep))
	}
	if rep[1].Token.Weak != true {
		t.Errorf("predictable uid must be flagged weak, got %+v", rep[1].Token)
	}
	if rep[0].Token.Weak {
		t.Errorf("random session token must not be flagged weak, got %+v", rep[0].Token)
	}
}

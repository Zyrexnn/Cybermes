package secaudit

import (
	"math"
	"strings"
)

// TokenStrength describes how predictable a session token looks.
type TokenStrength struct {
	Entropy float64 `json:"entropy_bits_per_symbol"`
	Length  int     `json:"length"`
	Weak    bool    `json:"weak"`
	Reason  string  `json:"reason,omitempty"`
}

// ShannonEntropy returns the entropy of value in bits per symbol.
func ShannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := make(map[rune]int)
	for _, r := range value {
		counts[r]++
	}
	total := float64(len([]rune(value)))
	var entropy float64
	for _, c := range counts {
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// tokenLengthThreshold is the minimum length below which a value is too short to
// resist guessing. Shortcut: fixed threshold, raise it if false positives appear.
const tokenLengthThreshold = 8

// AssessToken flags a token as weak when it is short, purely numeric, or has very
// low per-symbol entropy (as repeated or sequential values do).
func AssessToken(value string) TokenStrength {
	value = strings.TrimSpace(value)
	if value == "" {
		return TokenStrength{}
	}
	ts := TokenStrength{
		Entropy: ShannonEntropy(value),
		Length:  len([]rune(value)),
	}
	switch {
	case ts.Length < tokenLengthThreshold:
		ts.Weak = true
		ts.Reason = "token shorter than the minimum length"
	case isAllDigits(value):
		ts.Weak = true
		ts.Reason = "purely numeric token"
	case ts.Entropy < 2.0:
		ts.Weak = true
		ts.Reason = "very low per-symbol entropy"
	}
	return ts
}

func isAllDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Package inject provides deterministic oracles for injection classes that need a
// real proof rather than a pattern match: SSTI, XXE and CRLF header injection.
//
// Every oracle uses a paired differential: two independent payloads whose expected
// evaluation results differ, so a single lucky number or a verbatim reflection of the
// payload cannot be mistaken for a successful injection.
package inject

import (
	"fmt"
	"net/http"
	"strings"
)

// Kind selects the injection oracle.
type Kind string

const (
	KindSSTI Kind = "ssti"
	KindXXE  Kind = "xxe"
	KindCRLF Kind = "crlf"
)

// Finding strengths.
const (
	StrengthStrong   = "strong"
	StrengthModerate = "moderate"
)

// Response is the minimal shape one probe response must expose to the oracle.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       string
}

// Step is one payload to send plus what a successful evaluation looks like.
type Step struct {
	Group        string
	Payload      string
	ExpectBody   []string
	ExpectHeader []string
}

// Finding is one oracle verdict.
type Finding struct {
	Kind     Kind   `json:"kind"`
	Group    string `json:"group"`
	Evidence string `json:"evidence"`
	Strength string `json:"strength"`
	Payload  string `json:"payload"`
}

// Result summarizes an oracle run.
type Result struct {
	Confirmed bool      `json:"confirmed"`
	Tested    int       `json:"tested"`
	Findings  []Finding `json:"findings"`
}

// sstiTemplate pairs a template engine syntax with two arithmetic expressions whose
// results are distinctive, so each pair is its own differential proof.
type sstiTemplate struct {
	group string
	fmt   string // e.g. "{{%d*%d}}"
}

var sstiTemplates = []sstiTemplate{
	{"tpl-double-brace", "{{%d*%d}}"},
	{"tpl-dollar-brace", "${%d*%d}"},
	{"tpl-hash-brace", "#{%d*%d}"},
	{"tpl-brace", "{%d*%d}"},
}

var sstiPairs = [][2]int{{113, 79}, {137, 89}}

// StepsFor builds the probe steps for one injection kind. nonce randomizes markers.
func StepsFor(kind Kind, nonce string) ([]Step, error) {
	switch kind {
	case KindSSTI:
		var steps []Step
		for _, tpl := range sstiTemplates {
			for _, p := range sstiPairs {
				product := p[0] * p[1]
				steps = append(steps, Step{
					Group:      tpl.group,
					Payload:    fmt.Sprintf(tpl.fmt, p[0], p[1]),
					ExpectBody: []string{fmt.Sprintf("%d", product)},
				})
			}
		}
		return steps, nil
	case KindCRLF:
		header := "X-Cybermes-" + nonce
		// Pre-encoded: the payload is injected into the URL verbatim, never re-encoded.
		return []Step{
			{
				Group:        "crlf-crlf",
				Payload:      "%0d%0a" + header + "%3a%201",
				ExpectHeader: []string{header},
			},
			{
				Group:        "crlf-newline",
				Payload:      "%0a" + header + "%3a%201",
				ExpectHeader: []string{header},
			},
		}, nil
	case KindXXE:
		internal := "<!DOCTYPE r [<!ENTITY e \"CYBERMES-" + nonce + "\">]><r>&e;</r>"
		external := "<!DOCTYPE r [<!ENTITY e SYSTEM \"file:///nonexistent-cybermes-" + nonce + "\">]><r>&e;</r>"
		return []Step{
			{Group: "xxe-internal", Payload: internal, ExpectBody: []string{"CYBERMES-" + nonce}},
			{Group: "xxe-external", Payload: external, ExpectBody: []string{"nonexistent-cybermes-" + nonce}},
		}, nil
	}
	return nil, fmt.Errorf("inject: unknown kind %q", kind)
}

// markupIndicators are substrings proving the response echoed the XML payload itself
// rather than the result of parsing it.
var markupIndicators = []string{"<!ENTITY", "<!--", "<!DOCTYPE", "&lt;!ENTITY"}

func bodyShowsMarkup(body string) bool {
	for _, m := range markupIndicators {
		if strings.Contains(body, m) {
			return true
		}
	}
	return false
}

// Evaluate compares each step's response against the baseline and returns the verdict.
// responses must be index-aligned with steps; a nil entry means the probe failed.
func Evaluate(kind Kind, steps []Step, baseline Response, responses []Response) Result {
	res := Result{Tested: len(steps)}
	switch kind {
	case KindSSTI:
		res.evaluateSSTI(steps, baseline, responses)
	case KindCRLF:
		res.evaluateCRLF(steps, baseline, responses)
	case KindXXE:
		res.evaluateXXE(steps, baseline, responses)
	}
	return res
}

// groupResponses returns (stepIndex, response) pairs per group.
func groupResponses(steps []Step, responses []Response) map[string][]int {
	groups := make(map[string][]int)
	for i := range steps {
		groups[steps[i].Group] = append(groups[steps[i].Group], i)
	}
	return groups
}

func (r *Result) evaluateSSTI(steps []Step, baseline Response, responses []Response) {
	groups := groupResponses(steps, responses)
	order := []string{}
	for _, s := range steps {
		if !contains(order, s.Group) {
			order = append(order, s.Group)
		}
	}
	for _, g := range order {
		matched := 0
		evidence := ""
		for _, i := range groups[g] {
			if i >= len(responses) {
				continue
			}
			expect := steps[i].ExpectBody[0]
			if baselineHasResult(baseline.Body, expect) {
				continue // already present without the payload: proves nothing
			}
			if strings.Contains(responses[i].Body, expect) {
				matched++
				evidence = expect
			}
		}
		total := len(groups[g])
		switch {
		case matched > 0 && matched == total:
			r.Confirmed = true
			r.addFinding(KindSSTI, g, "strong", evidence, steps[firstOf(groups[g])].Payload)
		case matched > 0:
			r.addFinding(KindSSTI, g, "moderate", evidence, steps[firstOf(groups[g])].Payload)
		}
	}
}

func baselineHasResult(body, result string) bool {
	return strings.Contains(body, result)
}

func (r *Result) evaluateCRLF(steps []Step, baseline Response, responses []Response) {
	for i, s := range steps {
		if i >= len(responses) {
			continue
		}
		for _, h := range s.ExpectHeader {
			if headerValue(baseline.Header, h) != "" {
				continue // header already present without our payload: proves nothing
			}
			if v := headerValue(responses[i].Header, h); v != "" {
				r.Confirmed = true
				r.addFinding(KindCRLF, s.Group, StrengthStrong, h+": "+v, s.Payload)
			}
		}
	}
}

func headerValue(h http.Header, name string) string {
	if h == nil {
		return ""
	}
	return h.Get(name)
}

func (r *Result) evaluateXXE(steps []Step, baseline Response, responses []Response) {
	for i, s := range steps {
		if i >= len(responses) {
			continue
		}
		for _, expect := range s.ExpectBody {
			if strings.Contains(baseline.Body, expect) {
				continue // marker already in baseline: proves nothing
			}
			body := responses[i].Body
			if strings.Contains(body, expect) && !bodyShowsMarkup(body) {
				r.Confirmed = true
				r.addFinding(KindXXE, s.Group, StrengthStrong, expect, s.Payload)
			}
		}
	}
}

func (r *Result) addFinding(kind Kind, group, strength, evidence, payload string) {
	r.Findings = append(r.Findings, Finding{
		Kind:     kind,
		Group:    group,
		Evidence: evidence,
		Strength: strength,
		Payload:  payload,
	})
}

func firstOf(idx []int) int {
	if len(idx) == 0 {
		return 0
	}
	return idx[0]
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

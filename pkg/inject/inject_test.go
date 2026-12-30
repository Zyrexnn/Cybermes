package inject

import (
	"net/http"
	"strings"
	"testing"
)

const nonce = "a1b2c3d4"

func resp(status int, body string, header http.Header) Response {
	return Response{StatusCode: status, Header: header, Body: body}
}

func TestStepsFor_SSTIPairsTwoDistinctResults(t *testing.T) {
	steps, err := StepsFor(KindSSTI, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) < 4 {
		t.Fatalf("expected several SSTI probes, got %d", len(steps))
	}
	// Every group must carry >=2 steps so a single numeric coincidence cannot confirm.
	counts := map[string]int{}
	for _, s := range steps {
		counts[s.Group]++
		if !strings.Contains(s.Payload, "*") {
			t.Errorf("SSTI payload should be an arithmetic expression, got %q", s.Payload)
		}
	}
	for g, c := range counts {
		if c != 2 {
			t.Errorf("group %q has %d steps, want 2 (paired differential)", g, c)
		}
	}
}

func TestEvaluate_SSTIConfirmsWhenBothResultsAppearAndBaselineClean(t *testing.T) {
	steps, _ := StepsFor(KindSSTI, nonce)
	baseline := resp(200, "welcome", nil)
	responses := make([]Response, len(steps))
	for i, s := range steps {
		responses[i] = resp(200, "rendered: "+s.ExpectBody[0], nil)
	}
	res := Evaluate(KindSSTI, steps, baseline, responses)
	if !res.Confirmed {
		t.Fatalf("expected SSTI confirmed, got %+v", res)
	}
	if len(res.Findings) == 0 || res.Findings[0].Strength != StrengthStrong {
		t.Errorf("expected a strong finding, got %+v", res.Findings)
	}
}

func TestEvaluate_SSTIReflectionOnlyIsNotConfirmed(t *testing.T) {
	steps, _ := StepsFor(KindSSTI, nonce)
	baseline := resp(200, "welcome", nil)
	responses := make([]Response, len(steps))
	for i, s := range steps {
		// Server reflects the payload verbatim but never evaluates it.
		responses[i] = resp(200, "echo: "+s.Payload, nil)
	}
	if res := Evaluate(KindSSTI, steps, baseline, responses); res.Confirmed {
		t.Errorf("payload reflection must not confirm SSTI, got %+v", res)
	}
}

func TestEvaluate_SSTIResultAlreadyInBaselineIsNotEvidence(t *testing.T) {
	steps, _ := StepsFor(KindSSTI, nonce)
	var all []string
	for _, s := range steps {
		all = append(all, s.ExpectBody...)
	}
	baseline := resp(200, "stats page: "+strings.Join(all, " "), nil)
	responses := make([]Response, len(steps))
	for i, s := range steps {
		responses[i] = resp(200, "stats page: "+s.ExpectBody[0], nil) // same numbers as baseline
	}
	if res := Evaluate(KindSSTI, steps, baseline, responses); res.Confirmed {
		t.Errorf("numbers already present in baseline must not confirm SSTI, got %+v", res)
	}
}

func TestStepsFor_CRLFUsesNonceHeaderMarker(t *testing.T) {
	steps, err := StepsFor(KindCRLF, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) == 0 {
		t.Fatal("expected CRLF probes")
	}
	for _, s := range steps {
		header := "X-Cybermes-" + nonce
		if len(s.ExpectHeader) != 1 || s.ExpectHeader[0] != header {
			t.Errorf("expected header %q, got %+v", header, s.ExpectHeader)
		}
		// Two variants are intentional: %0d%0a and %0a alone (some filters strip \r only).
		if !strings.Contains(s.Payload, "%0a") {
			t.Errorf("payload must carry a line-break sequence, got %q", s.Payload)
		}
	}
}

func TestEvaluate_CRLFConfirmsOnInjectedResponseHeader(t *testing.T) {
	steps, _ := StepsFor(KindCRLF, nonce)
	h := http.Header{}
	h.Set("X-Cybermes-"+nonce, "injected")
	baseline := resp(200, "ok", http.Header{})
	responses := make([]Response, len(steps))
	for i := range steps {
		responses[i] = resp(200, "ok", h)
	}
	res := Evaluate(KindCRLF, steps, baseline, responses)
	if !res.Confirmed {
		t.Fatalf("expected CRLF header injection confirmed, got %+v", res)
	}
}

func TestEvaluate_XXEExternalConfirmedButReflectionRejected(t *testing.T) {
	steps, err := StepsFor(KindXXE, nonce)
	if err != nil {
		t.Fatal(err)
	}
	baseline := resp(200, "ok", nil)

	// Reflection: the whole XML body is echoed back, including our markers.
	reflected := make([]Response, len(steps))
	for i, s := range steps {
		reflected[i] = resp(200, "you sent: "+s.Payload, nil)
	}
	if res := Evaluate(KindXXE, steps, baseline, reflected); res.Confirmed {
		t.Errorf("full-body reflection must not confirm XXE, got %+v", res)
	}

	// Real external-entity resolution: parser error mentions our random file path.
	real := make([]Response, len(steps))
	for i, s := range steps {
		if s.Group == "xxe-external" {
			real[i] = resp(500, "failed to load external entity /nonexistent-cybermes-"+nonce, nil)
			continue
		}
		real[i] = resp(200, "ok", nil)
	}
	res := Evaluate(KindXXE, steps, baseline, real)
	if !res.Confirmed {
		t.Fatalf("expected XXE confirmation from parser error, got %+v", res)
	}
}

func TestStepsFor_RejectsUnknownKind(t *testing.T) {
	if _, err := StepsFor("sqli", nonce); err == nil {
		t.Fatal("expected unknown kind to be rejected")
	}
}

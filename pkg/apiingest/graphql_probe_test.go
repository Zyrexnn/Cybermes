package apiingest

import (
	"strings"
	"testing"
)

func TestAliasProbe_BatchesManyAliasesInOneQuery(t *testing.T) {
	q := AliasProbe("ab12cd", 25)
	if !strings.Contains(q, "a0:__typename") || !strings.Contains(q, "a24:__typename") {
		t.Errorf("alias probe must contain the full alias range, got %q", q)
	}
	if strings.Count(q, "a") < 25 {
		t.Errorf("expected 25 aliases, got %q", q)
	}
	if !strings.Contains(q, "ab12cd") {
		t.Errorf("alias probe must embed the nonce marker for correlation, got %q", q)
	}
}

func TestDepthProbe_NestsToRequestedDepth(t *testing.T) {
	q, depth := DepthProbe(12)
	if depth != 12 {
		t.Errorf("expected depth 12, got %d", depth)
	}
	// 12 nested selection sets + the one literal brace opening the JSON string.
	if strings.Count(q, "{") != 13 {
		t.Errorf("expected 12 nested selection sets, got %q", q)
	}
	if strings.Count(q, "}") != 13 {
		t.Errorf("selection sets must be balanced, got %q", q)
	}
}

func TestEvaluateAlias_ConfirmsWhenAllAliasesResolve(t *testing.T) {
	body := `{"data":{"a0":"Query","a1":"Query","a2":"Query","a3":"Query"}}`
	res := EvaluateAlias(body, 4)
	if !res.Confirmed {
		t.Fatalf("all aliases resolving must confirm unlimited batching, got %+v", res)
	}
}

func TestEvaluateAlias_RejectsValidationErrors(t *testing.T) {
	body := `{"errors":[{"message":"Validation error: too many aliases"}]}`
	res := EvaluateAlias(body, 25)
	if res.Confirmed {
		t.Errorf("a validation error means batching is limited, got %+v", res)
	}
	if res.Reason == "" {
		t.Error("reason must explain the rejection")
	}
}

func TestEvaluateAlias_PartialResolutionIsNotConfirmed(t *testing.T) {
	body := `{"data":{"a0":"Query","a1":"Query","a2":null}}`
	res := EvaluateAlias(body, 25)
	if res.Confirmed {
		t.Errorf("partial alias resolution is inconclusive, got %+v", res)
	}
}

func TestEvaluateDepth_ConfirmsWhenDeepestFieldIsValidated(t *testing.T) {
	// Server parsed the full nesting and only complained about the unknown field at depth.
	body := `{"errors":[{"message":"Cannot query field \"a1b2c3d4\" on type \"Query\""}]}`
	res := EvaluateDepth(body, 12)
	if !res.Confirmed {
		t.Fatalf("field-level error at depth means no depth limit, got %+v", res)
	}
}

func TestEvaluateDepth_RejectsWhenDepthLimitEnforced(t *testing.T) {
	body := `{"errors":[{"message":"Query depth 12 exceeds maximum allowed depth of 5"}]}`
	res := EvaluateDepth(body, 12)
	if res.Confirmed {
		t.Errorf("an explicit depth-limit error means the limit is enforced, got %+v", res)
	}
}

func TestEvaluateDepth_InconclusiveWhenNothingParsed(t *testing.T) {
	res := EvaluateDepth(`not json at all`, 12)
	if res.Confirmed {
		t.Errorf("unparseable response is inconclusive, got %+v", res)
	}
}

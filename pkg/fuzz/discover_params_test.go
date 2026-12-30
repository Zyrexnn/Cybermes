package fuzz

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// newParamProbeServer returns a handler where ?debug=1 changes the response and
// every other parameter leaves it unchanged.
func newParamProbeServer(hit *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hit++
		if r.URL.Query().Get("debug") != "" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("debug console: stack trace, env vars, admin=true"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("welcome to the landing page"))
	})
}

func TestDiscoverParams_FindsHiddenParamAndSkipsUnknown(t *testing.T) {
	var hits int
	srv := httptest.NewServer(newParamProbeServer(&hits))
	defer srv.Close()

	base, err := url.Parse(srv.URL + "/search?q=term")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := DiscoverParams(ctx, DiscoverParamsOptions{
		BaseURL:    base,
		ParamWords: []string{"debug", "nope", "alsonope"},
		RateLimit:  50,
		HTTPClient: srv.Client(),
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("DiscoverParams failed: %v", err)
	}

	if len(res.Found) != 1 {
		t.Fatalf("expected exactly 1 hidden param, got %d: %+v", len(res.Found), res.Found)
	}
	if res.Found[0].Param != "debug" {
		t.Errorf("expected param 'debug', got %q", res.Found[0].Param)
	}
	if !strings.HasPrefix(res.Found[0].URL, srv.URL+"/search?") {
		t.Errorf("probe URL must keep the base path, got %q", res.Found[0].URL)
	}
	if res.TotalProbed != 3 {
		t.Errorf("expected 3 probes, got %d", res.TotalProbed)
	}
}

func TestDiscoverParams_RejectsEmptyBaseAndBlankWords(t *testing.T) {
	base, _ := url.Parse("http://127.0.0.1/")
	if _, err := DiscoverParams(context.Background(), DiscoverParamsOptions{BaseURL: base}); err == nil {
		t.Fatal("expected error when no param words are given")
	}

	var hits int
	srv := httptest.NewServer(newParamProbeServer(&hits))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")

	res, err := DiscoverParams(context.Background(), DiscoverParamsOptions{
		BaseURL:    u,
		ParamWords: []string{"   ", "", "debug"},
		RateLimit:  50,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("DiscoverParams failed: %v", err)
	}
	if res.TotalProbed != 1 {
		t.Errorf("blank words must be skipped, expected 1 probe, got %d", res.TotalProbed)
	}
}

func TestDiscoverParams_URLValidatorGatesEveryProbe(t *testing.T) {
	var hits int
	srv := httptest.NewServer(newParamProbeServer(&hits))
	defer srv.Close()
	base, _ := url.Parse(srv.URL + "/search")

	blocked := errors.New("scope blocked")
	ctx := context.Background()
	res, err := DiscoverParams(ctx, DiscoverParamsOptions{
		BaseURL:    base,
		ParamWords: []string{"debug", "nope"},
		RateLimit:  50,
		HTTPClient: srv.Client(),
		URLValidator: func(ctx context.Context, rawURL string) error {
			return blocked
		},
	})
	if err == nil || !errors.Is(err, blocked) {
		t.Fatalf("expected scope error to surface, got %v", err)
	}
	if hits != 0 {
		t.Errorf("no request may be sent when the validator blocks, got %d hits", hits)
	}
	if res != nil && len(res.Found) != 0 {
		t.Errorf("expected no findings when blocked, got %+v", res.Found)
	}
}

package oob

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerateOffline_RFC1123AndQueryHandling_OQ08(t *testing.T) {
	// Callback with query string and underscore label
	res, err := GenerateOffline("https://listener.example.invalid/hook?token=abc#frag", "ssrf_test_1")
	if err != nil {
		t.Fatalf("GenerateOffline failed: %v", err)
	}
	if strings.Contains(res.Marker, "_") {
		t.Errorf("OQ-08: marker must be RFC 1123 compliant (no underscores): %s", res.Marker)
	}
	if !strings.Contains(res.CallbackHTTP, "/hook/"+res.Marker+"?token=abc") {
		t.Errorf("OQ-08: marker should be inserted into path before query string, got %s", res.CallbackHTTP)
	}
	if !strings.HasSuffix(res.CallbackDNS, ".listener.example.invalid") {
		t.Errorf("unexpected DNS callback: %s", res.CallbackDNS)
	}

	// IP literal host should omit CallbackDNS
	ipRes, err := GenerateOffline("http://127.0.0.1:8080/cb", "ip")
	if err != nil {
		t.Fatalf("GenerateOffline IP failed: %v", err)
	}
	if ipRes.CallbackDNS != "" {
		t.Errorf("OQ-08: IP literal host should not emit CallbackDNS, got %q", ipRes.CallbackDNS)
	}
}

func TestPollLive_RequiresOptInAndParsesHits(t *testing.T) {
	// Without AllowLive=true, must refuse without sending any network request
	if _, err := PollLive(context.Background(), LiveOptions{
		PollURL:   "http://127.0.0.1:1/poll",
		AllowLive: false,
	}); err == nil {
		t.Fatalf("expected PollLive to refuse when AllowLive=false")
	}

	mockInteract := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"protocol":"http","unique-id":"cbm-abc","remote-address":"1.2.3.4","timestamp":"2026-12-25T00:00:00Z"}]}`))
	}))
	defer mockInteract.Close()

	res, err := PollLive(context.Background(), LiveOptions{
		PollURL:   mockInteract.URL + "/poll",
		AllowLive: true,
		Client:    mockInteract.Client(),
	})
	if err != nil {
		t.Fatalf("PollLive failed: %v", err)
	}
	if !res.NetworkSent || len(res.Interactions) != 1 || res.Interactions[0].Protocol != "http" {
		t.Errorf("unexpected live poll result: %+v", res)
	}
}

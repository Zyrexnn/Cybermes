package takeover

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// stubResolver answers CNAME/A lookups from a fixed table; no real DNS is touched.
type stubResolver struct {
	cname map[string]string
	a     map[string][]net.IP
}

func (r stubResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if v, ok := r.cname[host]; ok {
		return v, nil
	}
	return "", errNoRecord
}

func (r stubResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if v, ok := r.a[host]; ok {
		return v, nil
	}
	return nil, errNoRecord
}

func TestMatchSignatureRecognisesDanglingServices(t *testing.T) {
	cases := []struct {
		cname, body string
		wantService string
	}{
		{"assets.acme.com.s3.amazonaws.com", "NoSuchBucket", "AWS S3"},
		{"acme.herokuapp.com", "No such app", "Heroku"},
		{"acme.github.io", "There isn't a GitHub Pages site here.", "GitHub Pages"},
	}
	for _, tc := range cases {
		got := MatchSignature(tc.cname, tc.body)
		if got == nil || got.Service != tc.wantService {
			t.Errorf("cname=%q body=%q: expected service %q, got %+v", tc.cname, tc.body, tc.wantService, got)
		}
	}
}

func TestMatchSignatureHealthySubdomainNotFlagged(t *testing.T) {
	if got := MatchSignature("app.acme.com", "<html>Welcome to Acme</html>"); got != nil {
		t.Errorf("healthy subdomain must not be flagged, got %+v", got)
	}
}

func TestFingerprintFlagsTakeoverWhenBodyMatchesCNAME(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("NoSuchBucket: The specified bucket does not exist"))
	}))
	defer srv.Close()

	res, err := Fingerprint(context.Background(), "assets.acme.com", srv.Client(), srv.URL, stubResolver{
		cname: map[string]string{"assets.acme.com": "assets.acme.com.s3.amazonaws.com"},
	})
	if err != nil {
		t.Fatalf("Fingerprint failed: %v", err)
	}
	if !res.Vulnerable || res.Service != "AWS S3" {
		t.Errorf("expected vulnerable AWS S3 takeover, got %+v", res)
	}
}

func TestFingerprintHealthySubdomainNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>Welcome to Acme</html>"))
	}))
	defer srv.Close()

	res, err := Fingerprint(context.Background(), "app.acme.com", srv.Client(), srv.URL, stubResolver{})
	if err != nil {
		t.Fatalf("Fingerprint failed: %v", err)
	}
	if res.Vulnerable {
		t.Errorf("healthy subdomain must not be flagged, got %+v", res)
	}
}

func TestFingerprintRejectsNonHTTPTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	if _, err := Fingerprint(context.Background(), "acme.com", srv.Client(), "ftp://acme.com", stubResolver{}); err == nil {
		t.Fatal("expected non-http(s) scheme to be rejected")
	}
}

func TestFingerprintStopsWhenContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Fingerprint(ctx, "acme.com", &http.Client{Timeout: time.Second}, "http://acme.com", stubResolver{}); err == nil {
		t.Fatal("expected context error")
	}
}

package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeNative_CapturesRawSetCookieValues(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "def", Path: "/", Secure: true, HttpOnly: true})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	res, err := ProbeTarget(context.Background(), ProbeOptions{
		TargetURL:   server.URL,
		PreferHttpx: false,
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SetCookies) != 2 {
		t.Fatalf("expected 2 raw Set-Cookie values, got %d: %+v", len(res.SetCookies), res.SetCookies)
	}
	if !containsPrefix(res.SetCookies, "session=abc") || !containsPrefix(res.SetCookies, "sid=def") {
		t.Errorf("unexpected cookie capture: %+v", res.SetCookies)
	}
}

func containsPrefix(list []string, prefix string) bool {
	for _, s := range list {
		if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

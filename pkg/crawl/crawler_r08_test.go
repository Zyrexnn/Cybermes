package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDeepCrawl_DiscoversJSBundleRobotsSitemapAndFiltersOutOfScope_R08(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>
			<a href="/dashboard">Dash</a>
			<a href="/logout">Logout</a>
			<script src="/static/app.js"></script>
		</body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`fetch("/api/v2/secret-export"); //# sourceMappingURL=/static/app.js.map`))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /internal-panel\nSitemap: /sitemap.xml\n"))
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0"?><urlset><url><loc>/api/v2/billing</loc></url></urlset>`))
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>dashboard</html>"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := CrawlTarget(context.Background(), CrawlOptions{
		TargetURL:    srv.URL + "/",
		Depth:        2,
		MaxEndpoints: 50,
		Timeout:      5 * time.Second,
		PreferKatana: false,
		URLValidator: func(ctx context.Context, rawURL string) error {
			if strings.Contains(rawURL, "/logout") {
				return fmt.Errorf("out of scope")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("CrawlTarget failed: %v", err)
	}

	found := map[string]bool{}
	for _, ep := range res.TopEndpoints {
		found[ep.Text] = true
		if strings.Contains(ep.Text, "/logout") {
			t.Errorf("F-14 regression: out-of-scope /logout leaked into crawl results: %s", ep.Text)
		}
	}

	expectedSubstrings := []string{
		"/api/v2/secret-export",
		"/static/app.js.map",
		"/internal-panel",
		"/api/v2/billing",
	}
	for _, want := range expectedSubstrings {
		ok := false
		for ep := range found {
			if strings.Contains(ep, want) {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("R-08: expected crawl to discover %q, got endpoints: %v", want, found)
		}
	}
}

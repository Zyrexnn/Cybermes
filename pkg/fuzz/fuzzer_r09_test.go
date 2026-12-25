package fuzz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSmartFuzz_Soft404SuppressionRecursionAndParamMining_R09(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Param mining check: ?debug=1 returns different body
		if r.URL.Path == "/" && r.URL.Query().Get("debug") != "" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DEBUG_TRACE_ENABLED_SECRET_DETAILS_1234567890"))
			return
		}
		switch r.URL.Path {
		case "/admin":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("REAL_ADMIN_DASHBOARD_UNIQUE_CONTENT_XYZ"))
		case "/admin/panel":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("REAL_ADMIN_SUBPANEL_DISCOVERED_BY_RECURSION"))
		default:
			// Soft-404: returns 200 OK with identical generic HTML for every nonexistent path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Page not found soft 404 fallback</body></html>"))
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	wlPath := filepath.Join(tmp, "wl.txt")
	if err := os.WriteFile(wlPath, []byte("admin\npanel\nnonexistent1\nnonexistent2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	paramWL := filepath.Join(tmp, "params.txt")
	if err := os.WriteFile(paramWL, []byte("foo\ndebug\nbar\n"), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := FuzzEndpoints(context.Background(), FuzzOptions{
		TargetURL:      srv.URL,
		WordlistPath:   wlPath,
		StatusCodes:    []int{200},
		RateLimit:      50,
		Timeout:        10 * time.Second,
		PreferFfuf:     false,
		AutoCalibrate:  true,
		Recursion:      true,
		RecursionDepth: 1,
		ParamWordlist:  paramWL,
	})
	if err != nil {
		t.Fatalf("FuzzEndpoints failed: %v", err)
	}

	paths := map[string]bool{}
	for _, m := range res.Matches {
		paths[strings.TrimPrefix(m.Path, "/")] = true
	}

	if paths["nonexistent1"] || paths["nonexistent2"] {
		t.Errorf("R-09: soft-404 paths should be suppressed, got matches: %+v", res.Matches)
	}
	if !paths["admin"] {
		t.Errorf("R-09: expected /admin match, got: %+v", res.Matches)
	}
	if !paths["admin/panel"] {
		t.Errorf("R-09: expected /admin/panel discovered via recursion, got: %+v", res.Matches)
	}
	if !paths["?debug=cybermes_probe_1"] && !hasParamMatch(res.Matches, "debug") {
		t.Errorf("R-09: expected query param 'debug' discovered via param mining, got: %+v", res.Matches)
	}
}

func hasParamMatch(matches []FuzzMatch, param string) bool {
	for _, m := range matches {
		if strings.Contains(m.Path, "?"+param+"=") || strings.Contains(m.URL, "?"+param+"=") {
			return true
		}
	}
	return false
}

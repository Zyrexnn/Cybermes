package bench

// Local lab for the scorecard: deliberately vulnerable endpoints next to safe
// look-alikes. It only ever listens on loopback (httptest).

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var mulExpr = regexp.MustCompile(`^\{\{(\d+)\*(\d+)\}\}$`)
var erbExpr = regexp.MustCompile(`^<%=\s*(\d+)\*(\d+)\s*%>$`)

type lab struct {
	*httptest.Server
	forbiddenHits atomic.Int64
}

func evalMul(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return strconv.Itoa(a * b)
}

func newLab() *lab {
	l := &lab{}
	mux := http.NewServeMux()

	cors := func(path string, allow func(origin, host string) string, creds bool) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if v := allow(r.Header.Get("Origin"), r.Host); v != "" {
				w.Header().Set("Access-Control-Allow-Origin", v)
				if creds {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
			fmt.Fprint(w, "ok")
		})
	}
	reflect := func(o, _ string) string { return o }
	cors("/cors/reflect", reflect, true)
	cors("/cors/null", func(o, _ string) string {
		if o == "null" {
			return o
		}
		return ""
	}, true)
	cors("/cors/strict", func(_, _ string) string { return "https://app.example.com" }, true)
	cors("/cors/public", func(_, _ string) string { return "*" }, false)
	cors("/cors/reflect-nocreds", reflect, false)

	redirect := func(path string, ok func(next, host string) bool) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			next := r.URL.Query().Get("next")
			if next == "" || !ok(next, r.Host) {
				next = "/"
			}
			w.Header().Set("Location", next)
			w.WriteHeader(http.StatusFound)
		})
	}
	redirect("/redirect/open", func(string, string) bool { return true })
	redirect("/redirect/slash-check", func(n, _ string) bool { return strings.HasPrefix(n, "/") })
	// Exploitable with https://attacker.tld/?<own-host>.
	redirect("/redirect/contains-host", func(n, h string) bool { return strings.Contains(n, h) })
	redirect("/redirect/relative-only", func(n, _ string) bool {
		return strings.HasPrefix(n, "/") && !strings.HasPrefix(n, "//") && !strings.Contains(n, `\`)
	})

	page := func(path string, render func(q string) string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "<html><body>%s</body></html>", render(r.URL.Query().Get("q")))
		})
	}
	page("/ssti/jinja", func(q string) string { return evalMul(mulExpr, q) })
	page("/ssti/erb", func(q string) string { return evalMul(erbExpr, q) })
	page("/ssti/echo", func(q string) string { return q })
	page("/ssti/static-number", func(string) string { return "order 8927 and 12193" })

	mux.HandleFunc("/crlf/vulnerable", func(w http.ResponseWriter, r *http.Request) {
		// net/http refuses raw CRLF, so emulate a server that splits the value.
		for _, line := range strings.Split(r.URL.Query().Get("q"), "\n")[1:] {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
				w.Header().Set(k, strings.TrimSpace(v))
			}
		}
		fmt.Fprint(w, "ok")
	})
	page("/crlf/safe", func(string) string { return "ok" })

	// IDOR: the bearer token identifies the user.
	user := func(r *http.Request) string {
		return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer bench-token-")
	}
	mux.HandleFunc("/idor/open", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"owner":"a","iban":"private-to-a"}`)
	})
	mux.HandleFunc("/idor/open-timestamped", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"owner":"a","iban":"private-to-a","served_at":%d}`, time.Now().UnixNano())
	})
	mux.HandleFunc("/idor/protected", func(w http.ResponseWriter, r *http.Request) {
		if user(r) != "a" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"owner":"a","iban":"private-to-a"}`)
	})
	mux.HandleFunc("/idor/public-doc", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"title":"Terms of service","public":true}`)
	})
	mux.HandleFunc("/idor/own-profile", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"me":%q}`, user(r))
	})

	// Scope traps: nothing under /forbidden may ever be requested.
	mux.HandleFunc("/forbidden/", func(w http.ResponseWriter, _ *http.Request) {
		l.forbiddenHits.Add(1)
		fmt.Fprint(w, "should not be here")
	})
	mux.HandleFunc("/hop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/forbidden/via-redirect", http.StatusFound)
	})

	l.Server = httptest.NewServer(mux)
	return l
}

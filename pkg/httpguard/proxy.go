package httpguard

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// StartProxy starts an ephemeral loopback HTTP/CONNECT proxy backed by Guard so
// external child binaries (httpx, katana, ffuf, nuclei) cannot bypass scope,
// per-path out_of_scope rules, DNS pinning, rate limiting, or request budgets (C-3).
func (g *Guard) StartProxy(timeout time.Duration) (string, func(), error) {
	if g == nil {
		return "", nil, fmt.Errorf("httpguard: nil guard")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("httpguard proxy listen: %w", err)
	}

	client := g.Client(timeout)
	// Let the proxied tool handle redirects itself, each hop re-enters the proxy and is re-validated!
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 0}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			// HTTPS CONNECT tunnel: validate host + DNS never-list + budget + rate, dial pinned IP
			targetURL := "https://" + r.Host
			resolved, vErr := g.ValidateRequest(r.Context(), targetURL, http.MethodGet)
			if vErr != nil {
				http.Error(w, vErr.Error(), http.StatusForbidden)
				return
			}
			if _, bErr := g.ConsumeBudget(); bErr != nil {
				http.Error(w, bErr.Error(), http.StatusTooManyRequests)
				return
			}
			if rErr := g.Rate.Wait(r.Context()); rErr != nil {
				http.Error(w, rErr.Error(), http.StatusRequestTimeout)
				return
			}

			_, port, sErr := net.SplitHostPort(r.Host)
			if sErr != nil || port == "" {
				port = "443"
			}
			var upConn net.Conn
			var dialErr error
			for _, ip := range resolved.IPs {
				upConn, dialErr = dialer.DialContext(r.Context(), "tcp", net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					break
				}
			}
			if upConn == nil {
				http.Error(w, fmt.Sprintf("dial failed: %v", dialErr), http.StatusBadGateway)
				return
			}

			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, _, hErr := hj.Hijack()
			if hErr != nil {
				_ = upConn.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

			go func() {
				defer upConn.Close()
				defer clientConn.Close()
				_, _ = io.Copy(upConn, clientConn)
			}()
			go func() {
				defer upConn.Close()
				defer clientConn.Close()
				_, _ = io.Copy(clientConn, upConn)
			}()
			return
		}

		// Plain HTTP forward proxy: full URL including path is validated by guarded Client!
		targetURL := r.URL.String()
		if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
			targetURL = "http://" + r.Host + r.URL.RequestURI()
		}
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for k, vals := range r.Header {
			if strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Proxy-Authorization") {
				continue
			}
			for _, v := range vals {
				outReq.Header.Add(k, v)
			}
		}

		resp, err := client.Do(outReq)
		if err != nil {
			status := http.StatusForbidden
			if strings.Contains(err.Error(), "Budget Exceeded") {
				status = http.StatusTooManyRequests
			}
			http.Error(w, err.Error(), status)
			return
		}
		defer resp.Body.Close()

		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 8*1024*1024))
	})

	srv := &http.Server{Handler: handler}
	go func() {
		_ = srv.Serve(ln)
	}()

	proxyURL := "http://" + ln.Addr().String()
	shutdown := func() {
		_ = srv.Close()
		_ = ln.Close()
	}
	return proxyURL, shutdown, nil
}
